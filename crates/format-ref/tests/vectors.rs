use std::{collections::BTreeMap, fs, path::Path, process::Command};

use clatra_format_ref::{
    Secret, Suite,
    blocks::open_block,
    config::{Config, Trust, verify_successor},
    entry::{EntryFile, open_entry},
    names::decrypt_name,
    slots::{Identity, SlotPayload},
};
use data_encoding::HEXLOWER;
use serde_json::Value;

const FILES: [&str; 7] = [
    "blocks", "config", "header", "invalid", "keys", "names", "slots",
];

fn stored() -> BTreeMap<String, Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1");
    read_dir(&dir)
}

fn read_dir(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            (name, fs::read(&path).unwrap())
        })
        .collect()
}

fn vectors(module: &str) -> Vec<Value> {
    serde_json::from_slice(&stored()[&format!("{module}.json")]).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    HEXLOWER.decode(v.as_str().unwrap().as_bytes()).unwrap()
}

fn array<const N: usize>(v: &Value) -> [u8; N] {
    hex(v).try_into().unwrap()
}

fn suite(v: &Value) -> Suite {
    Suite::from_id(v["inputs"]["suite"].as_u64().unwrap() as u16).unwrap()
}

#[test]
fn vectors_are_current() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("vectors");
    let _ = fs::remove_dir_all(&dir);
    let status = Command::new(env!("CARGO_BIN_EXE_emit-vectors"))
        .arg(&dir)
        .status()
        .unwrap();
    assert!(status.success());
    let (fresh, stored) = (read_dir(&dir), stored());
    assert!(fresh.keys().eq(stored.keys()));
    for (name, bytes) in &fresh {
        assert!(bytes == &stored[name], "{name} is out of date");
    }
}

#[test]
fn vectors_cover_all_modules() {
    let names: Vec<String> = stored().into_keys().collect();
    assert_eq!(names, FILES.map(|f| format!("{f}.json")));
    for module in FILES {
        let vectors = vectors(module);
        assert!(vectors.len() >= 3, "{module}");
        for v in &vectors {
            assert!(v["name"].is_string() && v["inputs"].is_object() && v["expected"].is_object());
        }
        if ["blocks", "slots"].contains(&module) {
            for id in [1, 2] {
                assert!(
                    vectors.iter().any(|v| v["inputs"]["suite"] == id),
                    "{module}"
                );
            }
        }
    }
}

/// The vectors must also work in the reading direction.
#[test]
fn vectors_open_with_public_api() {
    for v in vectors("blocks") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let key = Secret::from_bytes(array(&i["file_key"]));
        let index = i["index"].as_u64().unwrap();
        let opened = open_block(
            suite(&v),
            &key,
            &array(&i["file_id"]),
            index,
            &hex(&e["sealed"]),
        );
        assert_eq!(opened, Ok(hex(&i["plaintext"])), "{}", v["name"]);
    }
    for v in vectors("names") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let key = Secret::from_bytes(array(&i["name_key"]));
        let encrypted = e["encrypted"].as_str().unwrap();
        let name = decrypt_name(&key, &array(&i["parent_dir_id"]), encrypted).unwrap();
        assert_eq!(name, e["normalized"].as_str().unwrap(), "{}", v["name"]);
    }
    for v in vectors("header") {
        if let Some(file) = v["expected"].get("file") {
            let entry = EntryFile::decode(&hex(file)).unwrap();
            assert_eq!(entry.encode(), hex(file), "{}", v["name"]);
        }
    }
    for v in vectors("config") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let cfg = Config::decode(&hex(&e["config"])).unwrap();
        assert_eq!(cfg.hash(), array::<32>(&e["hash"]));
        let me = SlotPayload {
            root: Secret::from_bytes(array(&e["root"])),
            identity: Identity::from_seed(&Secret::from_bytes(array(&i["signer_identity"]))),
        };
        assert_eq!(cfg.open(&me), Ok(Trust::SignedBySelf), "{}", v["name"]);
    }
}

#[test]
fn invalid_vectors_are_rejected() {
    for v in vectors("invalid") {
        let i = &v["inputs"];
        let decode = |field: &str| Config::decode(&hex(&i[field]));
        let result = match i["operation"].as_str().unwrap() {
            "decode_config" => decode("config").map(drop),
            "decode_entry" => EntryFile::decode(&hex(&i["file"])).map(drop),
            "open_entry" => open_entry(
                &decode("config").unwrap(),
                &Secret::from_bytes(array(&i["root"])),
                &array(&i["dir_id"]),
                i["disk_name"].as_str().unwrap(),
                &hex(&i["file"]),
            )
            .map(drop),
            "verify_successor" => {
                verify_successor(&decode("previous").unwrap(), &decode("next").unwrap())
            }
            other => panic!("unknown operation {other}"),
        };
        let error = format!("{:?}", result.expect_err("must be rejected"));
        assert_eq!(v["expected"]["error"], error, "{}", v["name"]);
    }
}
