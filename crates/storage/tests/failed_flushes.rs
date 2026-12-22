//! The only test in its program: the count of failed flushes goes for the
//! whole program, and what others store meanwhile would be refused.
#![cfg(unix)]

use std::fs;

use clatra_storage::{
    Store,
    disk::{Disk, RealDisk},
    layout::ConfigName,
};

/// `/dev/null` cannot be flushed. The count goes for all disks: they can lie
/// on one drive.
#[test]
fn failed_flushes_are_counted() {
    let dir = format!("{}/failed_flushes", env!("CARGO_TARGET_TMPDIR"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let (disk, devices) = (RealDisk::new(&dir), RealDisk::new("/dev"));
    disk.create("f", b"1").unwrap();
    disk.sync("f").unwrap();
    disk.sync_dir("").unwrap();
    disk.push("f").unwrap();
    // There is nothing to flush here.
    disk.sync("missing").unwrap_err();
    disk.push_dir("missing").unwrap_err();
    assert_eq!(disk.failed_flushes(), 0);
    devices.sync_dir("null").unwrap_err();
    assert_eq!(disk.failed_flushes(), 1);
    devices.push_dir("null").unwrap_err();
    assert_eq!(disk.failed_flushes(), 2);
    // What failed before is over.
    let config = ConfigName::new(0, &[0; 32]);
    Store::new(&disk).put_config(&config, b"config").unwrap();
    fs::remove_dir_all(&dir).unwrap();
}
