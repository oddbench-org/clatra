//! The core must read everything in `vectors/v1` and reject what is invalid.

use std::{fs, path::Path};

use clatra_core::{
    FormatError, Secret,
    access::RootKeys,
    blocks::open_block,
    config::{Config, EpochAccess, Trust, verify_successor},
    entry::{EntryFile, EntryKind, EntryMeta, open_entry, open_meta, padded_len},
    fingerprint::{fingerprint_bytes, fingerprint_link, fingerprint_words, parse_fingerprint},
    header::{VerifyingKey, leaf_hash, merkle_root, unwrap_file_key, verify_header, wrap_file_key},
    keys::{check_of, derive_epoch_keys, name_key_of},
    names::{decrypt_name, encrypt_name, shorten},
    open,
    request::{Request, open_request},
    slots::{
        Identity, Slot, SlotPayload, fingerprint, open_keyfile_slot, open_password_slot,
        open_recipient_slot, open_recovery_slot,
    },
};
use data_encoding::HEXLOWER;
use serde_json::Value;

fn vectors(module: &str) -> Vec<Value> {
    let path = format!("../../vectors/v1/{module}.json");
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    let vectors: Vec<Value> = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert!(!vectors.is_empty());
    vectors
}

fn hex(v: &Value) -> Vec<u8> {
    HEXLOWER.decode(v.as_str().unwrap().as_bytes()).unwrap()
}

fn array<const N: usize>(v: &Value) -> [u8; N] {
    hex(v).try_into().unwrap()
}

fn secret<const N: usize>(v: &Value) -> Secret<N> {
    Secret::from_bytes(array(v))
}

fn text(v: &Value) -> String {
    String::from_utf8(hex(v)).unwrap()
}

#[test]
fn every_file_is_tested() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1");
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    let tested = [
        "blocks", "config", "header", "invalid", "keys", "names", "request", "slots",
    ];
    assert_eq!(files, tested.map(|f| format!("{f}.json")));
}

#[test]
fn keys() {
    for v in vectors("keys") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        if i.get("kek").is_some() {
            let opened = open(&secret(&i["kek"]), &hex(&i["aad"]), &hex(&e["wrapped"]));
            assert_eq!(opened, Ok(hex(&i["key"])), "{}", v["name"]);
        } else {
            let (root, storage_id) = (secret(&i["root"]), array(&i["vault_id"]));
            assert_eq!(
                name_key_of(&root, &storage_id).expose(),
                &array(&e["name_key"])
            );
            assert_eq!(check_of(&root, &storage_id), array(&e["check"]));
            // The key for file keys is not given out, so it is used.
            let keys = RootKeys::of(&root, &storage_id, [0; 32]);
            let wrapped = wrap_file_key(&keys, &[1; 16], &Secret::from_bytes([2; 32]));
            let aad = [&b"clatra/v1/file-key"[..], &[1; 16]].concat();
            let opened = open(&secret(&e["file_wrap"]), &aad, &wrapped);
            assert_eq!(opened, Ok(vec![2; 32]), "{}", v["name"]);
            // Until the switch.
            let epoch = i["epoch"].as_u64().unwrap() as u32;
            let keys = derive_epoch_keys(&root, &storage_id, epoch);
            assert_eq!(keys.config_mac.expose(), &array(&e["config_mac"]));
            assert_eq!(keys.epoch_chain.expose(), &array(&e["epoch_chain"]));
        }
    }
}

#[test]
fn blocks() {
    for v in vectors("blocks") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let sealed = hex(&e["sealed"]);
        let index = i["index"].as_u64().unwrap();
        let key = secret(&i["file_key"]);
        let opened = open_block(&key, &array(&i["file_id"]), index, &sealed);
        assert_eq!(opened, Ok(hex(&i["plaintext"])), "{}", v["name"]);
        assert_eq!(leaf_hash(&sealed), array(&e["leaf_hash"]));
    }
}

#[test]
fn names() {
    for v in vectors("names") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let (key, dir) = (secret(&i["name_key"]), array(&i["parent_dir_id"]));
        let encrypted = encrypt_name(&key, &dir, &text(&i["name_utf8"])).unwrap();
        assert_eq!(e["encrypted"], encrypted, "{}", v["name"]);
        let name = decrypt_name(&key, &dir, &encrypted).unwrap();
        assert_eq!(e["normalized"], name);
        assert_eq!(
            e["shortened"].as_str().map(String::from),
            shorten(&encrypted)
        );
    }
}

#[test]
fn headers() {
    for v in vectors("header") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let leaves =
            |v: &Value| -> Vec<[u8; 32]> { v.as_array().unwrap().iter().map(array).collect() };
        if let Some(length) = i.get("length") {
            assert_eq!(padded_len(length.as_u64().unwrap()), e["padded"].as_u64());
            continue;
        }
        if let Some(root) = e.get("merkle_root") {
            assert_eq!(
                merkle_root(&leaves(&i["leaves"])),
                array(root),
                "{}",
                v["name"]
            );
            continue;
        }
        let entry = EntryFile::decode(&hex(&e["file"])).unwrap();
        assert_eq!(entry.encode(), hex(&e["file"]), "{}", v["name"]);
        assert_eq!(entry.leaves, leaves(&i["leaves"]));
        let h = &entry.header;
        assert_eq!(h.encode(), hex(&e["header"]));
        assert_eq!(h.version, i["version"].as_u64().unwrap());

        let vault_id = array(&i["vault_id"]);
        let vk = VerifyingKey::decode(&hex(&e["verifying_key"])).unwrap();
        assert_eq!(verify_header(h, &vault_id, &entry.signature, &vk), Ok(()));
        let full = i["encrypted_name"].as_str().unwrap();
        let on_disk = shorten(full).unwrap_or(full.into());
        assert_eq!(
            entry.check_place(&array(&i["parent_dir_id"]), &on_disk),
            Ok(full)
        );

        let root = RootKeys::of(&secret(&i["root"]), &vault_id, h.root);
        let key = unwrap_file_key(&root, &h.file_id, &h.wrapped_file_key).unwrap();
        assert_eq!(key.expose(), &array(&i["file_key"]));
        let m = &i["meta"];
        let mtime_ms = m["mtime_ms"].as_i64().unwrap();
        let expected = match h.kind {
            EntryKind::File => EntryMeta::File {
                size: m["size"].as_u64().unwrap(),
                mtime_ms,
            },
            EntryKind::Directory => EntryMeta::Directory {
                dir_id: array(&m["dir_id"]),
                mtime_ms,
            },
            EntryKind::Symlink => EntryMeta::Symlink {
                target: text(&m["target_utf8"]),
                mtime_ms,
            },
        };
        assert_eq!(
            open_meta(&key, &h.file_id, h.kind, &h.meta_enc),
            Ok(expected)
        );
    }
}

/// Slots are only encoded inside a configuration: puts `slot` in place of the
/// only slot, which is for a recipient.
fn decode_slot(slot: &[u8]) -> Slot {
    let start = [0x81, 0x83, 0x04, 0x59, 0x04, 0x60];
    let slot_len = 5 + 1120 + 2 + 24 + 32 + 16;
    let configs = vectors("config");
    let created = |v: &&Value| v["name"] == "create-suite2";
    let config = hex(&configs.iter().find(created).unwrap()["expected"]["config"]);
    let at = config.windows(6).position(|w| w == start).unwrap() + 1;
    let spliced = [&config[..at], slot, &config[at + slot_len..]].concat();
    let config = Config::decode(&spliced).unwrap();
    assert_eq!(config.encode(), spliced);
    config.members[0].slots[0].clone()
}

#[test]
fn slots() {
    for v in vectors("slots") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let identity = Identity::from_seed(&secret(&i["identity"]));
        if let Some(expected) = e.get("fingerprint") {
            let vk = identity.signing.verifying_key();
            let kem = identity.kem.public_key();
            assert_eq!(*expected, fingerprint(&kem, &vk));
            let print = fingerprint_bytes(&kem, &vk);
            assert_eq!(e["words"], fingerprint_words(&print));
            assert_eq!(e["link"], fingerprint_link(&print));
            for form in ["fingerprint", "words", "link"] {
                let text = e[form].as_str().unwrap();
                assert_eq!(parse_fingerprint(text), Ok(print), "{form}");
                assert_eq!(parse_fingerprint(&text.to_lowercase()), Ok(print));
            }
            assert_eq!(vk.encode(), hex(&e["verifying_key"]));
            assert_eq!(kem.encode(), hex(&e["kem_public"]));
            continue;
        }
        let slot = decode_slot(&hex(&e["slot"]));
        let root: [u8; 32] = array(&i["root"]);
        let keyfile = i.get("keyfile").map(hex);
        let payload = if let Some(password) = i.get("password_utf8") {
            open_password_slot(&text(password), keyfile.as_deref(), &slot)
        } else if let Some(key) = i.get("recovery_key") {
            open_recovery_slot(&secret(key), &slot)
        } else if let Some(keyfile) = keyfile {
            open_keyfile_slot(&keyfile, &slot)
        } else {
            open_recipient_slot(&identity, &slot)
        };
        let payload = payload.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(payload.root.expose(), &root, "{name}");
        assert_eq!(payload.identity.seed().expose(), identity.seed().expose());
    }
}

#[test]
fn configs() {
    for v in vectors("config") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let cfg = Config::decode(&hex(&e["config"])).unwrap();
        assert_eq!(cfg.encode(), hex(&e["config"]));
        assert_eq!(cfg.hash(), array(&e["hash"]));
        let me = SlotPayload {
            root: secret(&e["root"]),
            identity: Identity::from_seed(&secret(&i["signer_identity"])),
        };
        assert_eq!(cfg.open(&me), Ok(Trust::SignedBySelf), "{}", v["name"]);
        if let Some(previous) = i.get("previous") {
            let previous = Config::decode(&hex(previous)).unwrap();
            assert_eq!(verify_successor(&previous, &cfg), Ok(()));
            let old_root = cfg.epoch_root(&me.root, previous.epoch).unwrap();
            assert_eq!(old_root.expose(), &array(&i["root"]));
        }
    }
}

#[test]
fn requests() {
    for v in vectors("request") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let vault_id = array(&i["vault_id"]);
        let file_name = e["file_name"].as_str().unwrap();
        let stem = file_name.strip_suffix(".clq").unwrap();
        let request = open_request(&hex(&e["request"]), &vault_id, stem).unwrap();
        assert_eq!(request.encode(), hex(&e["request"]), "{name}");
        assert_eq!(request.member_id(), array(&e["member_id"]), "{name}");
        assert_eq!(request.created_ms, i["created_ms"].as_u64().unwrap());
        let asked = i
            .get("name_utf8")
            .map(|n| String::from_utf8(hex(n)).unwrap());
        assert_eq!(request.name, asked, "{name}");
        let fingerprint = request.fingerprint();
        assert_eq!(e["words"], fingerprint_words(&fingerprint));
        assert_eq!(e["link"], fingerprint_link(&fingerprint));

        // The one who asks writes the same bytes.
        let identity = Identity::from_seed(&Secret::from_bytes(array(&i["identity"])));
        let asked = asked.as_deref();
        let made = Request::new(vault_id, &identity, request.created_ms, asked).unwrap();
        assert_eq!(made, request, "{name}");
        assert_eq!(identity.id(), request.member_id());
    }
}

#[test]
fn invalid() {
    for v in vectors("invalid") {
        let i = &v["inputs"];
        let decode = |field: &str| Config::decode(&hex(&i[field]));
        let result = match i["operation"].as_str().unwrap() {
            "decode_config" => decode("config").map(drop),
            "decode_entry" => EntryFile::decode(&hex(&i["file"])).map(drop),
            "open_entry" => open_entry(
                &EpochAccess::new(&decode("config").unwrap(), &secret(&i["root"])).unwrap(),
                &array(&i["dir_id"]),
                i["disk_name"].as_str().unwrap(),
                &hex(&i["file"]),
            )
            .map(drop)
            .map_err(FormatError::in_present_words),
            "decode_request" => open_request(
                &hex(&i["request"]),
                &array(&i["vault_id"]),
                i["file_name"]
                    .as_str()
                    .unwrap()
                    .strip_suffix(".clq")
                    .unwrap(),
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
