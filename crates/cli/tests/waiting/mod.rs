//! Time for tests of the program.

use std::{fs, path::Path};

use clatra_storage::{Log, disk::RealDisk};

/// Has everything that this device waits for waited long enough, as if it had
/// been looked at for a month. `states` is the folder given as `--state-dir`;
/// something must have been looked at with `check` before.
pub fn let_a_month_pass(states: &Path) {
    const NAME: &str = "waiting.log";
    let disk = RealDisk::new(states);
    let mut count = 0;
    for entry in fs::read_dir(states).unwrap() {
        let dir = entry.unwrap().file_name().into_string().unwrap();
        if !states.join(&dir).join(NAME).exists() {
            continue;
        }
        let (_, records) = Log::open(&disk, &dir, NAME).unwrap();
        let mut bytes = records.iter().next().unwrap().to_vec();
        // A version, then for each its hash, the time waited and the last
        // look.
        for record in bytes[1..].chunks_mut(48) {
            record[32..40].copy_from_slice(&(31 * 86_400_000_u64).to_be_bytes());
            count += 1;
        }
        Log::create(&disk, &dir, NAME, &bytes).unwrap();
    }
    assert!(count > 0, "nothing is waited for");
}
