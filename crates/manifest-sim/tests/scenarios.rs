use std::collections::{BTreeMap, BTreeSet};

use clatra_manifest_sim::{Alarm, Device, Folder, SyncClient};
use proptest::prelude::*;

const DIR: &str = "d";

fn sync(device: &mut Device, remote: &mut Folder) {
    SyncClient::sync(&mut device.local, remote);
    device.merge_conflicts();
}

/// Syncs every device in turn until nothing changes.
fn settle(devices: &mut [&mut Device], remote: &mut Folder) {
    for _ in 0..20 {
        let before = remote.clone();
        for d in devices.iter_mut() {
            sync(d, remote);
            SyncClient::sync(&mut d.local, remote);
        }
        let same = devices.iter().all(|d| d.local.same_files(remote));
        if same && before.same_files(remote) {
            return;
        }
    }
    panic!("devices do not converge");
}

/// Two devices that both know file `x`.
fn pair() -> (Device, Device, Folder) {
    let (mut a, mut b, mut remote) = (Device::new(1), Device::new(2), Folder::default());
    a.write_file(DIR, "x", b"base").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    (a, b, remote)
}

fn contents(d: &Device) -> Vec<Vec<u8>> {
    d.files(DIR).into_iter().map(|(_, data)| data).collect()
}

#[test]
fn disjoint_writes() {
    let (mut a, mut b, mut remote) = pair();
    a.write_file(DIR, "a", b"from a").unwrap();
    b.write_file(DIR, "b", b"from b").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    for d in [&a, &b] {
        assert_eq!(d.check(), []);
        let names: Vec<String> = d.files(DIR).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["a", "b", "x"]);
    }
}

#[test]
fn same_file_writes() {
    // The device that syncs last wins the name, whatever its id or version.
    for (extra_a, a_first) in [(false, true), (false, false), (true, true), (true, false)] {
        let (mut a, mut b, mut remote) = pair();
        if extra_a {
            a.write_file(DIR, "x", b"draft").unwrap();
        }
        a.write_file(DIR, "x", b"from a").unwrap();
        b.write_file(DIR, "x", b"from b").unwrap();
        if a_first {
            settle(&mut [&mut a, &mut b], &mut remote);
        } else {
            settle(&mut [&mut b, &mut a], &mut remote);
        }
        for d in [&a, &b] {
            assert_eq!(d.check(), []);
            let mut data = contents(d);
            data.sort();
            assert_eq!(data, [b"from a".to_vec(), b"from b".to_vec()]);
        }
    }
}

#[test]
fn write_vs_delete() {
    for (extra_versions, a_first) in [(false, true), (false, false), (true, true), (true, false)] {
        let (mut a, mut b, mut remote) = pair();
        a.write_file(DIR, "x", b"keep me").unwrap();
        if extra_versions {
            b.write_file(DIR, "x", b"draft").unwrap();
            b.write_file(DIR, "x", b"draft 2").unwrap();
        }
        b.delete_file(DIR, "x").unwrap();
        if a_first {
            settle(&mut [&mut a, &mut b], &mut remote);
        } else {
            settle(&mut [&mut b, &mut a], &mut remote);
        }
        for d in [&a, &b] {
            assert_eq!(d.check(), []);
            assert_eq!(contents(d), [b"keep me".to_vec()]);
        }
    }
}

#[test]
fn plain_delete() {
    let (mut a, mut b, mut remote) = pair();
    a.delete_file(DIR, "x").unwrap();
    b.write_file(DIR, "y", b"other").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    for d in [&a, &b] {
        assert_eq!(d.check(), []);
        assert_eq!(contents(d), [b"other".to_vec()]);
    }
}

#[test]
fn three_rounds() {
    let (mut a, mut b, mut remote) = pair();
    for round in 0..3u8 {
        a.write_file(DIR, "x", &[b'a', round]).unwrap();
        b.write_file(DIR, "x", &[b'b', round]).unwrap();
        b.write_file(DIR, "y", &[b'y', round]).unwrap();
        settle(&mut [&mut a, &mut b], &mut remote);
        for d in [&a, &b] {
            assert_eq!(d.check(), []);
            for writer in *b"aby" {
                assert!(contents(d).contains(&vec![writer, round]));
            }
        }
    }
}

#[test]
fn real_rollback() {
    let (mut a, mut b, mut remote) = pair();
    let old = remote.clone();
    a.write_file(DIR, "x", b"new").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    remote.copy_from(&old, "d/x", "d/x");
    sync(&mut b, &mut remote);
    assert_eq!(b.check(), [Alarm::Rollback { path: "d/x".into() }]);
}

#[test]
fn full_rollback_detected_by_known_device_only() {
    let (mut a, mut b, mut remote) = pair();
    let mut old = remote.clone();
    a.write_file(DIR, "x", b"new").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    sync(&mut b, &mut old);
    let path = "d/.manifest".to_string();
    assert_eq!(b.check(), [Alarm::Rollback { path }]);
    // A new device has nothing to compare with: a documented limit.
    let mut fresh = Device::new(3);
    sync(&mut fresh, &mut old);
    assert_eq!(fresh.check(), []);
}

#[test]
fn real_removal() {
    let (_, _, mut remote) = pair();
    remote.remove("d/x");
    let mut fresh = Device::new(3);
    sync(&mut fresh, &mut remote);
    assert_eq!(fresh.check(), [Alarm::Missing { path: "d/x".into() }]);
}

#[test]
fn forged_conflict_copy_is_not_adopted() {
    let (mut a, mut b, mut remote) = pair();
    let old = remote.clone();
    a.write_file(DIR, "x", b"new").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    remote.copy_from(&old, "d/x", "d/x (conflict 1)");
    sync(&mut b, &mut remote);
    let path = "d/x (conflict 1)".to_string();
    assert_eq!(b.check(), [Alarm::Unlisted { path }]);
}

/// The provider replays the old file and the old manifest as a conflict copy.
#[test]
fn replayed_manifest_does_not_undo_deletion() {
    for swap in [false, true] {
        let (mut a, mut b, mut remote) = pair();
        let old = remote.clone();
        a.delete_file(DIR, "x").unwrap();
        settle(&mut [&mut a, &mut b], &mut remote);
        let (stale, current) = ("d/.manifest", "d/.manifest (conflict 1)");
        if swap {
            let now = remote.clone();
            remote.copy_from(&now, stale, current);
            remote.copy_from(&old, stale, stale);
        } else {
            remote.copy_from(&old, stale, current);
        }
        remote.copy_from(&old, "d/x", "d/x");
        sync(&mut b, &mut remote);
        assert_eq!(b.check(), [Alarm::Unlisted { path: "d/x".into() }]);
    }
}

/// The same replay hidden behind a genuine concurrent change of another file.
#[test]
fn deletion_survives_replay_during_a_real_conflict() {
    let (mut a, mut b, mut remote) = pair();
    let old = remote.clone();
    a.delete_file(DIR, "x").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    let mut offline = Device::new(4);
    sync(&mut offline, &mut old.clone());
    offline.write_file(DIR, "z", b"offline").unwrap();
    // The provider delivers the honest concurrent manifest with the old file.
    remote.copy_from(&offline.local, "d/.manifest", "d/.manifest (conflict 1)");
    remote.copy_from(&offline.local, "d/z", "d/z");
    remote.copy_from(&old, "d/x", "d/x");
    sync(&mut b, &mut remote);
    assert_eq!(b.check(), [Alarm::Unlisted { path: "d/x".into() }]);
}

/// Writing into a rolled back directory must not hide the rollback.
#[test]
fn write_after_rollback_keeps_the_alarm() {
    let (mut a, mut b, mut remote) = pair();
    let mut old = remote.clone();
    for data in [b"new 1", b"new 2"] {
        b.write_file(DIR, "x", data).unwrap();
    }
    settle(&mut [&mut a, &mut b], &mut remote);
    sync(&mut b, &mut old);
    let path = "d/.manifest".to_string();
    let alarm = Alarm::Rollback { path };
    assert_eq!(b.check(), std::slice::from_ref(&alarm));
    for _ in 0..2 {
        assert_eq!(b.write_file(DIR, "y", b"more"), Err(alarm.clone()));
        assert_eq!(b.delete_file(DIR, "x"), Err(alarm.clone()));
        assert_eq!(b.check(), std::slice::from_ref(&alarm));
    }
}

/// Sync clients transfer files one by one, so a file can arrive before the
/// manifest. The alarm is then premature and clears once syncing ends.
#[test]
fn partial_sync_raises_transient_alarm() {
    let (mut a, mut b, mut remote) = pair();
    let mut partial = remote.clone();
    a.write_file(DIR, "y", b"new").unwrap();
    sync(&mut a, &mut remote);
    partial.copy_from(&remote, "d/y", "d/y");
    sync(&mut b, &mut partial);
    assert_eq!(b.check(), [Alarm::Unlisted { path: "d/y".into() }]);
    sync(&mut b, &mut remote);
    assert_eq!(b.check(), []);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    /// Three devices, several offline rounds, any sync order: no alarms, and
    /// every device's last write of a round is still stored somewhere.
    #[test]
    fn random_histories(
        rounds in prop::collection::vec(
            (prop::collection::vec((0..3usize, 0..3usize, any::<bool>()), 0..8), 0..3usize),
            1..5,
        )
    ) {
        let mut devices = [Device::new(1), Device::new(2), Device::new(3)];
        let mut remote = Folder::default();
        let mut stamp = 0u32;
        for (ops, first) in rounds {
            let mut last: BTreeMap<(usize, usize), Option<Vec<u8>>> = BTreeMap::new();
            let mut wrote = BTreeSet::new();
            for (device, file, write) in ops {
                let name = ["x", "y", "z"][file];
                if write {
                    wrote.insert(file);
                    stamp += 1;
                    let data = stamp.to_be_bytes().to_vec();
                    devices[device].write_file(DIR, name, &data).unwrap();
                    last.insert((device, file), Some(data));
                } else {
                    devices[device].delete_file(DIR, name).unwrap();
                    last.insert((device, file), None);
                }
            }
            let [a, b, c] = &mut devices;
            let mut order = [a, b, c];
            order.rotate_left(first);
            settle(&mut order, &mut remote);
            for d in &devices {
                prop_assert_eq!(d.check(), []);
                let stored = contents(d);
                for file in 0..3 {
                    let ops: Vec<_> = last.iter().filter(|((_, f), _)| *f == file).collect();
                    if !ops.is_empty() && !wrote.contains(&file) {
                        let name = ["x", "y", "z"][file];
                        prop_assert!(d.files(DIR).iter().all(|(n, _)| n != name), "{} is back", name);
                    }
                }
                for data in last.values().flatten() {
                    prop_assert!(stored.contains(data), "lost write {:?}", data);
                }
            }
        }
    }
}

// Known limits of this merge rule. Each test passes once the attack raises an
// alarm; a production manifest must pass them all.
#[test]
#[ignore = "known limit of the prototype"]
fn limit_overwritten_version_as_copy() {
    let (mut a, mut b, mut remote) = pair();
    let old = remote.clone();
    let mut c = Device::new(3);
    sync(&mut c, &mut old.clone());
    a.write_file(DIR, "x", b"new").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    c.write_file(DIR, "z", b"z").unwrap();
    remote.copy_from(&c.local, "d/.manifest", "d/.manifest (conflict 1)");
    remote.copy_from(&c.local, "d/z", "d/z");
    remote.copy_from(&old, "d/x", "d/x (conflict 1)");
    sync(&mut b, &mut remote);
    assert_ne!(b.check(), []);
}

#[test]
#[ignore = "known limit of the prototype"]
fn limit_withheld_concurrent_write() {
    let (mut a, mut b, mut remote) = pair();
    a.write_file(DIR, "x", b"keep me").unwrap();
    b.write_file(DIR, "x", b"1").unwrap();
    b.write_file(DIR, "x", b"2").unwrap();
    b.delete_file(DIR, "x").unwrap();
    sync(&mut b, &mut remote);
    remote.copy_from(&a.local, "d/.manifest", "d/.manifest (conflict 1)");
    remote.remove("d/x");
    sync(&mut b, &mut remote);
    assert_ne!(b.check(), []);
}

#[test]
#[ignore = "known limit of the prototype"]
fn limit_withheld_conflict_copy() {
    let (mut a, mut b, mut remote) = pair();
    a.write_file(DIR, "x", b"from a").unwrap();
    b.write_file(DIR, "x", b"from b").unwrap();
    sync(&mut b, &mut remote);
    remote.copy_from(&a.local, "d/.manifest", "d/.manifest (conflict 1)");
    sync(&mut b, &mut remote);
    assert_ne!(b.check(), []);
}

#[test]
#[ignore = "known limit of the prototype"]
fn limit_write_hides_single_file_rollback() {
    let (mut a, mut b, mut remote) = pair();
    let old = remote.clone();
    a.write_file(DIR, "x", b"new").unwrap();
    settle(&mut [&mut a, &mut b], &mut remote);
    remote.copy_from(&old, "d/x", "d/x");
    sync(&mut b, &mut remote);
    assert_ne!(b.check(), []);
    assert!(b.write_file(DIR, "x", b"edit of the old text").is_err());
}
