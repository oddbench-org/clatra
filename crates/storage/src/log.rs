//! A file that only grows: a first record with everything and later records
//! with changes.
//!
//! Every record is flushed before the next one is written, so a power loss can
//! damage only the last one. Damage anywhere else is an error: the content must
//! not be lost silently.

use std::{
    io::{self, ErrorKind},
    ops::Range,
};

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::{
    Error,
    disk::{Disk, NodeKind, none_failed_since},
};

const MAGIC: &[u8; 16] = b"clatra-records-1";
const TEMP_EXT: &str = ".tmp";
/// Before the content: the id of the log and the length.
const HEAD: usize = 16 + 4;
const HASH: usize = 32;
/// A file so large is certainly not ours.
const MAX_LEN: u64 = 1 << 32;
/// Changes that are kept even if the first record is small.
const MIN_CHANGES: u64 = 1 << 20;

#[derive(Debug)]
pub struct Log<D> {
    disk: D,
    /// Directory of the file, which must not be used for anything else.
    dir: String,
    path: String,
    /// Random, so that a record can be recognized inside a damaged file.
    id: [u8; 16],
    /// Hash of the last record. The next one covers it.
    last: [u8; HASH],
    first_len: u64,
    len: u64,
    /// The end of the file is not certain; only a new file helps.
    is_broken: bool,
    /// Last record of a file that was just opened. If its flush failed before,
    /// it can be read although it is not on the disk.
    unsure: Vec<u8>,
}

/// What was in the file.
#[derive(Debug)]
pub struct Records {
    bytes: Vec<u8>,
    found: Vec<Range<usize>>,
    /// The last record was incomplete and is left out. Usually its writing was
    /// interrupted, but damage to it looks the same, and so does damage that
    /// wipes out everything up to the end of the file.
    pub is_cut: bool,
}

impl Records {
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.found.iter().map(|range| &self.bytes[range.clone()])
    }
}

impl<D: Disk> Log<D> {
    /// Makes the file, replacing an older one. The directory must exist.
    pub fn create(disk: D, dir: &str, name: &str, content: &[u8]) -> io::Result<Log<D>> {
        let mut log = Log {
            disk,
            dir: dir.into(),
            path: format!("{dir}/{name}"),
            id: [0; 16],
            last: [0; HASH],
            first_len: 0,
            len: 0,
            is_broken: true,
            unsure: Vec::new(),
        };
        log.rewrite(content)?;
        Ok(log)
    }

    /// `NotFound` if there is no file.
    pub fn open(disk: D, dir: &str, name: &str) -> Result<(Log<D>, Records), Error> {
        let path = format!("{dir}/{name}");
        let bytes = disk.read(&path, MAX_LEN)?;
        // The program may have stopped right after the renaming: otherwise the
        // old file could come back after new records were added to this one.
        disk.sync_dir(dir)?;
        for (name, kind) in disk.list(dir)? {
            if kind == NodeKind::File && name.ends_with(TEMP_EXT) {
                // Only takes up space.
                let _ = disk.remove_file(&format!("{dir}/{name}"));
            }
        }

        let rest = bytes.strip_prefix(MAGIC).ok_or(Error::Damaged)?;
        let id: [u8; 16] = *rest.first_chunk().ok_or(Error::Damaged)?;
        let (mut last, mut offset) = ([0; HASH], MAGIC.len());
        let (mut found, mut first_len) = (Vec::new(), 0);
        while let Some((content, hash)) = record_at(&bytes, offset, &id, &last) {
            (last, offset) = (hash, content.end + HASH);
            if found.is_empty() {
                first_len = offset as u64;
            }
            found.push(content);
        }
        let is_cut = offset < bytes.len();
        let has_more = || bytes[offset + 1..].windows(id.len()).any(|w| w == id);
        // The first record was complete before the file got its name.
        if found.is_empty() || (is_cut && has_more()) {
            return Err(Error::Damaged);
        }
        let log = Log {
            disk,
            dir: dir.into(),
            path,
            id,
            last,
            first_len,
            len: offset as u64,
            is_broken: is_cut,
            // The first one was flushed before the file got its name.
            unsure: match &found[1..] {
                [.., last] => bytes[last.start - HEAD..last.end + HASH].to_vec(),
                [] => Vec::new(),
            },
        };
        let records = Records {
            bytes,
            found,
            is_cut,
        };
        Ok((log, records))
    }

    /// Adds a record; when this returns `Ok`, it survives a power loss. After
    /// an error it may or may not be there.
    ///
    /// `whole` returns a first record that includes the change. It is used when
    /// many changes have piled up and when adding has failed.
    pub fn add(&mut self, change: &[u8], whole: impl FnOnce() -> Vec<u8>) -> io::Result<()> {
        let is_long = self.len - self.first_len > self.first_len.max(MIN_CHANGES);
        if !self.is_broken && !is_long && self.append(change).is_ok() {
            return Ok(());
        }
        self.rewrite(&whole())
    }

    fn append(&mut self, content: &[u8]) -> io::Result<()> {
        let (record, hash) = record(&self.id, &self.last, content)?;
        check_len(self.len + record.len() as u64)?;
        if !self.unsure.is_empty() {
            // Separately: only one record at a time may be in danger.
            let start = self.len - self.unsure.len() as u64;
            self.write(start, &self.unsure)?;
            self.unsure.clear();
        }
        self.write(self.len, &record)?;
        self.len += record.len() as u64;
        self.last = hash;
        Ok(())
    }

    fn write(&self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let failed_before = self.disk.failed_flushes();
        self.disk.write_at(&self.path, offset, bytes)?;
        self.disk.sync(&self.path)?;
        none_failed_since(&self.disk, failed_before)
    }

    fn rewrite(&mut self, content: &[u8]) -> io::Result<()> {
        self.is_broken = true;
        let mut random = [0; 32];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        let (id, name) = random.split_at(16);
        let id = id.try_into().expect("16 bytes");
        let (record, hash) = record(&id, &[0; HASH], content)?;
        let bytes = [&MAGIC[..], &record].concat();
        check_len(bytes.len() as u64)?;
        let temp = format!("{}/{}{TEMP_EXT}", self.dir, HEXLOWER.encode(name));
        let failed_before = self.disk.failed_flushes();
        let placed = self
            .disk
            .create(&temp, &bytes)
            .and_then(|()| self.disk.sync(&temp))
            .and_then(|()| none_failed_since(&self.disk, failed_before))
            .and_then(|()| self.disk.rename(&temp, &self.path));
        if let Err(e) = placed {
            let _ = self.disk.remove_file(&temp);
            return Err(e);
        }
        self.disk.sync_dir(&self.dir)?;
        (self.id, self.last) = (id, hash);
        self.len = bytes.len() as u64;
        self.first_len = self.len;
        self.is_broken = false;
        self.unsure.clear();
        Ok(())
    }
}

/// What is written must be readable again.
fn check_len(len: u64) -> io::Result<()> {
    if len > MAX_LEN {
        return Err(ErrorKind::FileTooLarge.into());
    }
    Ok(())
}

/// The bytes of a record and its hash.
fn record(id: &[u8; 16], last: &[u8; HASH], content: &[u8]) -> io::Result<(Vec<u8>, [u8; HASH])> {
    let len = u32::try_from(content.len()).map_err(|_| ErrorKind::FileTooLarge)?;
    let mut bytes = [&id[..], &len.to_be_bytes(), content].concat();
    let hash = hash(last, &bytes);
    bytes.extend(hash);
    Ok((bytes, hash))
}

fn hash(last: &[u8; HASH], record: &[u8]) -> [u8; HASH] {
    let hash = Sha256::new_with_prefix(last).chain_update(record);
    hash.finalize().into()
}

/// Where the content of a valid record is, and the hash of the record.
fn record_at(
    bytes: &[u8],
    offset: usize,
    id: &[u8; 16],
    last: &[u8; HASH],
) -> Option<(Range<usize>, [u8; HASH])> {
    let rest = &bytes[offset..];
    let (head, tail) = rest.split_at_checked(HEAD)?;
    let len = u32::from_be_bytes(*head.strip_prefix(id)?.first_chunk()?) as usize;
    let stored = tail.get(len..)?.first_chunk::<HASH>()?;
    let start = offset + HEAD;
    let hash = hash(last, &rest[..HEAD + len]);
    (*stored == hash).then_some((start..start + len, hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Fault, TestDisk};

    const DIR: &str = "s";
    const PATH: &str = "s/log";

    fn disk() -> TestDisk {
        let disk = TestDisk::new();
        disk.create_dir(DIR).unwrap();
        disk.settle();
        disk
    }

    fn create(disk: &TestDisk) -> Log<&TestDisk> {
        Log::create(disk, DIR, "log", b"0").unwrap()
    }

    fn read(disk: &TestDisk) -> Result<(String, bool), Error> {
        let (_, records) = Log::open(disk, DIR, "log")?;
        let text = records.iter().flatten().map(|b| char::from(*b)).collect();
        Ok((text, records.is_cut))
    }

    #[test]
    fn records_come_back_in_order() {
        let disk = disk();
        assert!(matches!(read(&disk), Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound));
        let mut log = create(&disk);
        assert_eq!(read(&disk).unwrap(), ("0".into(), false));
        for change in ["1", "", "23"] {
            log.add(change.as_bytes(), || panic!("adding is enough"))
                .unwrap();
        }
        assert_eq!(read(&disk).unwrap(), ("0123".into(), false));
        let (mut log, _) = Log::open(&disk, DIR, "log").unwrap();
        log.add(b"4", || panic!("adding is enough")).unwrap();
        assert_eq!(read(&disk).unwrap(), ("01234".into(), false));
    }

    #[test]
    fn many_changes_are_put_together() {
        let disk = disk();
        let mut log = create(&disk);
        let change = vec![b'x'; MIN_CHANGES as usize / 2];
        let mut rewritten = 0;
        for _ in 0..7 {
            log.add(&change, || {
                rewritten += 1;
                b"whole".to_vec()
            })
            .unwrap();
            assert!(disk.len(PATH).unwrap() < 2 * MIN_CHANGES);
        }
        assert_eq!(rewritten, 2);
        assert!(read(&disk).unwrap().0.starts_with("whole"));
        // With a large first record, more are kept.
        let large = vec![b'y'; 3 * MIN_CHANGES as usize];
        let mut log = Log::create(&disk, DIR, "log", &large).unwrap();
        for _ in 0..6 {
            log.add(&change, || panic!("too early")).unwrap();
        }
    }

    #[test]
    fn incomplete_record_is_not_written_over() {
        // A shorter one would leave the rest of it behind.
        let disk = disk();
        let mut log = create(&disk);
        log.add(&[b'x'; 200], || panic!("adding is enough"))
            .unwrap();
        disk.set_len(PATH, disk.len(PATH).unwrap() - 1).unwrap();
        let (mut log, records) = Log::open(&disk, DIR, "log").unwrap();
        assert!(records.is_cut);
        log.add(b"1", || b"01".to_vec()).unwrap();
        assert_eq!(read(&disk).unwrap(), ("01".into(), false));
    }

    #[test]
    fn record_that_was_not_flushed_is_not_built_upon() {
        for (step, second) in (0..4).flat_map(|n| [(n, Fault::PowerLoss), (n, Fault::Elsewhere)]) {
            for seed in 0..40 {
                let disk = disk();
                let mut log = create(&disk);
                log.add(b"1", || panic!("adding is enough")).unwrap();
                // The flush fails, and the program stops before the repair.
                disk.fail_after(1, Fault::Once);
                assert!(log.append(b"2").is_err());
                let (mut log, records) = Log::open(&disk, DIR, "log").unwrap();
                assert_eq!(records.iter().count(), 3);
                // Once more, also with a second fault on the way.
                disk.fail_after(step, second);
                let mut sure = log.add(b"3", || b"0123".to_vec()).is_ok();
                if disk.resume() || second == Fault::Elsewhere {
                    sure &= log.add(b"4", || panic!("adding is enough")).is_ok();
                    assert!(sure);
                }
                disk.restart(seed);
                let (text, _) = read(&disk).unwrap();
                assert!("01234".starts_with(&text) && text.len() >= 2, "{text}");
                assert!(!sure || text == "01234", "{second:?} {step} {seed}: {text}");
            }
        }
    }

    #[test]
    fn work_goes_on_after_opening_and_a_failure() {
        // The last ones are never reached: no failure at all.
        for step in 0..20 {
            let disk = disk();
            let mut log = create(&disk);
            log.add(b"1", || panic!("adding is enough")).unwrap();
            let (mut log, _) = Log::open(&disk, DIR, "log").unwrap();
            disk.fail_after(step, Fault::Once);
            for n in 2..=5 {
                let change = n.to_string();
                log.add(change.as_bytes(), || upto(n).into()).unwrap();
            }
            disk.resume();
            assert_eq!(read(&disk).unwrap(), (upto(5), false), "{step}");
        }
    }

    /// Records as text: the state after the n-th change is "012…n".
    fn upto(n: usize) -> String {
        "0123456789"[..=n].into()
    }

    #[test]
    fn power_loss_keeps_everything_that_was_confirmed() {
        for fault in [Fault::PowerLoss, Fault::Once, Fault::Elsewhere] {
            for step in 0.. {
                let mut is_reached = false;
                for seed in 0..40 {
                    let disk = disk();
                    let mut log = create(&disk);
                    disk.fail_after(step, fault);
                    let (mut sure, mut tried) = (0, 0);
                    for n in 1..=4 {
                        tried = n;
                        let change = n.to_string();
                        if log.add(change.as_bytes(), || upto(n).into()).is_ok() {
                            sure = n;
                        } else if fault == Fault::PowerLoss {
                            break;
                        }
                    }
                    is_reached |= !disk.resume();
                    disk.restart(seed);
                    let (text, _) = read(&disk).unwrap();
                    let possible: Vec<_> = (sure..=tried).map(upto).collect();
                    assert!(possible.contains(&text), "{fault:?} {step} {seed}: {text}");

                    // Work goes on, and another power loss takes nothing.
                    let (mut log, _) = Log::open(&disk, DIR, "log").unwrap();
                    let whole = format!("{text}+");
                    log.add(b"+", || whole.clone().into()).unwrap();
                    disk.restart(seed + 1);
                    assert_eq!(read(&disk).unwrap(), (whole, false));
                    assert_eq!(disk.list(DIR).unwrap().len(), 1);
                }
                if !is_reached {
                    assert!(step > 6);
                    break;
                }
            }
        }
    }

    #[test]
    fn new_file_is_whole_after_a_power_loss() {
        for (step, fault) in (0..4).flat_map(|n| [(n, Fault::PowerLoss), (n, Fault::Elsewhere)]) {
            for seed in 0..40 {
                let disk = disk();
                create(&disk);
                disk.fail_after(step, fault);
                let is_made = Log::create(&disk, DIR, "log", b"new").is_ok();
                assert!(!is_made || fault == Fault::Elsewhere);
                disk.restart(seed);
                let (text, is_cut) = read(&disk).unwrap();
                let is_right = text == "new" || (text == "0" && !is_made);
                assert!(!is_cut && is_right, "{fault:?} {step} {seed}: {text}");
                // Nothing is left of the attempt.
                assert_eq!(disk.list(DIR).unwrap().len(), 1);
            }
        }
    }

    #[test]
    fn new_name_is_flushed_before_records_are_added() {
        for seed in 0..40 {
            let disk = disk();
            create(&disk);
            // The program stops right after the renaming.
            disk.fail_after(3, Fault::Once);
            assert!(Log::create(&disk, DIR, "log", b"new").is_err());
            disk.resume();
            let (mut log, records) = Log::open(&disk, DIR, "log").unwrap();
            assert_eq!(records.iter().collect::<Vec<_>>(), [b"new"]);
            log.add(b"+", || panic!("adding is enough")).unwrap();
            disk.restart(seed);
            assert_eq!(read(&disk).unwrap().0, "new+");
        }
    }

    #[test]
    fn damage_is_not_taken_for_an_interrupted_write() {
        let disk = disk();
        let mut log = create(&disk);
        for change in [b"1", b"2"] {
            log.add(change, || panic!("adding is enough")).unwrap();
        }
        let good = disk.read(PATH, MAX_LEN).unwrap();
        let record = HEAD + 1 + HASH;
        let last = good.len() - record;
        assert_eq!(last, MAGIC.len() + 2 * record);
        let set = |bytes: &[u8]| {
            disk.set_len(PATH, 0).unwrap();
            disk.write_at(PATH, 0, bytes).unwrap();
        };
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            set(&bad);
            let result = read(&disk);
            if at < last {
                assert!(matches!(result, Err(Error::Damaged)), "{at}: {result:?}");
            } else {
                assert_eq!(result.unwrap(), ("01".into(), true), "{at}");
            }
        }
        for len in 0..good.len() {
            set(&good[..len]);
            match read(&disk) {
                Ok((text, is_cut)) => {
                    assert!(len >= MAGIC.len() + record);
                    let whole = (len - MAGIC.len()) / record;
                    let expected = (upto(whole - 1), !(len - MAGIC.len()).is_multiple_of(record));
                    assert_eq!((text, is_cut), expected);
                }
                Err(Error::Damaged) => assert!(len < MAGIC.len() + record),
                Err(e) => panic!("{e:?}"),
            }
        }
        // Records of the same file in another order.
        let (head, records) = good.split_at(MAGIC.len());
        let [a, b, c] = [0, 1, 2].map(|i| &records[i * record..][..record]);
        set(&[head, a, c, b].concat());
        assert!(matches!(read(&disk), Err(Error::Damaged)));
    }
}
