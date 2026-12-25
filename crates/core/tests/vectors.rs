//! The core must read everything in `vectors` and reject what is invalid. The
//! cases of `next/ed25519` and `next/xwing` are read in `header` and `identity`,
//! which have the functions for them. Changes and files with ways to sign in
//! are read here and made in `people`: only inside the crate can random bytes
//! be given.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use clatra_core::{
    FormatError, Secret,
    access::{RootKeys, Writer},
    blocks::open_block,
    config::{Config, EpochAccess, Trust, verify_successor},
    entry::{EntryFile, EntryKind, EntryMeta, open_entry, open_meta, padded_len},
    fingerprint::{fingerprint_bytes, fingerprint_link, fingerprint_words, parse_fingerprint},
    header::{VerifyingKey, leaf_hash, merkle_root, unwrap_file_key, verify_header, wrap_file_key},
    keys::{check_of, derive_epoch_keys, name_key_of},
    names::{decrypt_name, encrypt_existing_name, encrypt_name, shorten},
    open,
    people::{
        self, About, Change, ChangeFile, Checked, Facts, FileRef, HashList, Id, KeyRing, OlderRoot,
        PublicKeys, Role, View, WayKey, WayKind, WaysFile, open_roots, ways_in_use,
    },
    request::{Request, open_request},
    slots::{
        Identity, Slot, SlotPayload, fingerprint, open_keyfile_slot, open_password_slot,
        open_recipient_slot, open_recovery_slot,
    },
};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use serde_json::{Value, json};
use sha2::Sha512;

fn vectors(module: &str) -> Vec<Value> {
    of_set("v1", module)
}

fn of_set(set: &str, module: &str) -> Vec<Value> {
    let path = format!("../../vectors/{set}/{module}.json");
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
    let v1 = [
        "blocks", "config", "header", "invalid", "keys", "names", "request", "slots",
    ];
    let next = [
        "config",
        "ed25519",
        "invalid",
        "keys",
        "request",
        "sets",
        "signed-sets",
        "ways",
        "xwing",
    ];
    for (set, tested) in [("v1", &v1[..]), ("next", &next)] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
        let mut files: Vec<_> = fs::read_dir(dir.join(set))
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        let tested: Vec<_> = tested.iter().map(|f| format!("{f}.json")).collect();
        assert_eq!(files, tested);
    }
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
            let epoch = i["epoch"].as_u64().unwrap() as u32;
            let keys = derive_epoch_keys(&root, &storage_id, epoch);
            assert_eq!(keys.config_mac.expose(), &array(&e["config_mac"]));
            assert_eq!(keys.epoch_chain.expose(), &array(&e["epoch_chain"]));
        }
    }
}

#[test]
fn keys_of_a_root() {
    for v in of_set("next", "keys") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let (root, storage_id) = (secret(&i["root"]), array(&i["vault_id"]));
        let name_key = name_key_of(&root, &storage_id);
        assert_eq!(name_key.expose(), &array(&e["name_key"]), "{name}");
        assert_eq!(check_of(&root, &storage_id), array(&e["check"]), "{name}");
        assert!(wraps_with(&root, &storage_id, &e["file_wrap"]), "{name}");

        // The key for older roots is not given out either. That it is used
        // shows where changes are opened; here the text of the format is
        // checked with it.
        let (prk, hkdf) = Hkdf::<Sha512>::extract(Some(&storage_id), root.expose());
        assert_eq!(prk.to_vec(), hex(&e["prk"]), "{name}");
        assert_eq!(text(&e["info"]["older_roots"]), "clatra/v1/older-roots");
        for (key, info) in e["info"].as_object().unwrap() {
            let mut derived = vec![0; hex(&e[key]).len()];
            hkdf.expand(&hex(info), &mut derived).unwrap();
            assert_eq!(derived, hex(&e[key]), "{name}: {key}");
        }
    }
}

/// Whether the keys of `root` wrap file keys with `file_wrap`, which is not
/// given out.
fn wraps_with(root: &Secret<32>, storage_id: &[u8; 16], file_wrap: &Value) -> bool {
    let keys = RootKeys::of(root, storage_id, [0; 32]);
    let me = Identity::generate();
    let writer = Writer::new(&me, &keys);
    let wrapped = wrap_file_key(&writer, &[1; 16], &Secret::from_bytes([2; 32]));
    let aad = [&b"clatra/v1/file-key"[..], &[1; 16]].concat();
    open(&secret(file_wrap), &aad, &wrapped) == Ok(vec![2; 32])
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
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let (key, dir) = (secret(&i["name_key"]), array(&i["parent_dir_id"]));
        let of_root = name_key_of(&secret(&i["root"]), &array(&i["vault_id"]));
        assert_eq!(of_root.expose(), key.expose(), "{name}");
        let encrypted = e["encrypted"].as_str().unwrap();
        let given = text(&i["name_utf8"]);
        let made = encrypt_name(&key, &dir, &given);
        if i["only_read"] == true {
            assert_eq!(made, Err(FormatError::InvalidName), "{name}");
        } else {
            assert_eq!(made.as_deref(), Ok(encrypted), "{name}");
        }
        let looked_for = encrypt_existing_name(&key, &dir, &given);
        assert_eq!(looked_for.as_deref(), Ok(encrypted), "{name}");
        let read = decrypt_name(&key, &dir, encrypted).unwrap();
        assert_eq!(e["normalized"], read, "{name}");
        assert_eq!(e["shortened"].as_str(), shorten(encrypted).as_deref());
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
        assert_eq!(h.hash(), array(&e["header_hash"]));
        assert_eq!(h.root, array(&i["change"]));
        assert_eq!(h.signer, array(&e["signer"]));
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

        assert!(wraps_with(&secret(&i["root"]), &vault_id, &e["file_wrap"]));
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
            "encrypt_name" => encrypt_name(
                &secret(&i["name_key"]),
                &array(&i["parent_dir_id"]),
                &text(&i["name_utf8"]),
            )
            .map(drop),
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

fn identity(v: &Value) -> Identity {
    Identity::from_seed(&secret(v))
}

fn ring_of<'a>(identities: impl IntoIterator<Item = &'a Value>) -> KeyRing {
    KeyRing::of(&identities.into_iter().map(identity).collect::<Vec<_>>())
}

/// The hash that a file is named by. Another form of the name is none.
fn hash_in_name(name: &Value, extension: &str) -> Result<[u8; 32], FormatError> {
    let stem = name.as_str().unwrap().strip_suffix(extension).unwrap();
    let hash = HEXLOWER.decode(stem.as_bytes());
    let hash = hash.map_err(|_| FormatError::Malformed)?;
    hash.try_into().map_err(|_| FormatError::Malformed)
}

/// Reads and checks a change. In front of the file is what the room for the
/// label may hold: anything.
fn read_change(
    file: &[u8],
    name: &Value,
    storage_id: &Value,
    ring: &KeyRing,
) -> Result<(ChangeFile, Change), FormatError> {
    let buffer = [&[0xaa; ChangeFile::ROOM_IN_FRONT][..], file].concat();
    let name = hash_in_name(name, ".clc")?;
    let mut read = ChangeFile::read(buffer, &name, &array(storage_id))?;
    let checked = read.check(ring);
    // Whatever comes of it, the file can be copied.
    assert!(read.bytes() == file);
    match checked? {
        Checked::Change(change) => Ok((read, change)),
        // The vectors have the same word for this as for other kinds of files,
        // where it is an error.
        Checked::Newer(newer) => Err(FormatError::UnknownVersion(newer.version)),
    }
}

fn list(v: &Value) -> &[Value] {
    v.as_array().unwrap()
}

fn sorted<T: Ord>(items: impl Iterator<Item = T>) -> Vec<T> {
    let mut items: Vec<T> = items.collect();
    items.sort();
    items
}

/// What a change says about somebody: id, role, files, mark.
type Said = ([u8; 32], u64, Option<Vec<[u8; 32]>>, u64);

#[test]
fn changes() {
    let stranger = Identity::generate();
    for v in of_set("next", "config") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let ring = ring_of([&i["signer_identity"]]);
        let (bytes, storage) = (hex(&e["change"]), &i["vault_id"]);
        let (file, change) = read_change(&bytes, &e["file_name"], storage, &ring).unwrap();
        assert_eq!(change.hash, array(&e["hash"]), "{name}");
        assert_eq!(change.signer, array(&e["signer"]), "{name}");
        assert_eq!(file.start(), &people::Start::read(&bytes[..55]).unwrap());

        let asked = list(&i["people"]).iter().map(|p| -> Said {
            let keys = (hex(&p["verifying_key"]), hex(&p["kem_public"]));
            let id = *PublicKeys::decode(&keys.0, &keys.1).unwrap().id();
            let files = p["files"].as_array();
            let files = files.map(|files| sorted(files.iter().map(array)));
            let number = |field: &str| p[field].as_u64().unwrap();
            (id, number("role"), files, number("mark"))
        });
        let said = change.people.iter().map(|p| -> Said {
            let files = p.files.as_ref().map(|files| files.to_vec());
            (p.who, p.role as u64, files, p.mark.into())
        });
        assert_eq!(said.collect::<Vec<_>>(), sorted(asked), "{name}");
        let ids: Vec<_> = change.people.iter().map(|p| p.who).collect();
        assert_eq!(ids, sorted(list(&e["people"]).iter().map(array)), "{name}");
        let ids_of_keys: Vec<_> = change.keys.iter().map(|k| *k.id()).collect();
        assert_eq!(ids_of_keys, ids, "{name}");
        let known = sorted(list(&i["known"]).iter().map(array));
        assert_eq!(change.known[..], known, "{name}");
        assert_eq!(change.padding, i["padding"].as_bool(), "{name}");
        let to: Vec<_> = list(&e["wraps"]).iter().map(|w| array(&w["id"])).collect();
        assert_eq!(change.to[..], to, "{name}");
        assert_eq!(change.check, array(&e["check"]), "{name}");

        let root = secret(&e["root"]);
        for one in list(&i["to"]).iter().filter_map(|to| to.get("identity")) {
            let opened = change.open_root(&file, &identity(one)).unwrap();
            assert_eq!(opened.unwrap().expose(), root.expose(), "{name}");
        }
        assert!(change.open_root(&file, &stranger).unwrap().is_none());

        let mut older: Vec<(_, Secret<32>)> = (list(&i["older"]).iter())
            .map(|older| (array(&older["change"]), secret(&older["root"])))
            .collect();
        older.sort_by_key(|(id, _)| *id);
        assert!(change.older.iter().eq(older.iter().map(|(id, _)| id)));
        let check = |id: &[u8; 32]| {
            let (_, root) = older.iter().find(|(one, _)| one == id)?;
            Some(check_of(root, &array(storage)))
        };
        let opened = change.open_older_roots(&file, &root, check).unwrap();
        assert_eq!(opened.len(), older.len(), "{name}");
        for ((id, opened), (expected_id, expected)) in opened.iter().zip(&older) {
            assert_eq!(id, expected_id, "{name}");
            let OlderRoot::Right(opened) = opened else {
                panic!("{name}: another root");
            };
            assert_eq!(opened.expose(), expected.expose(), "{name}");
        }
    }
}

/// What opens a way, from the inputs that made it.
fn with_key<T>(way: &Value, open: impl FnOnce(&WayKey) -> T) -> T {
    let key_file = way.get("key_file").map(hex);
    if let Some(password) = way.get("password_utf8") {
        let text = &text(password);
        let key_file = key_file.as_deref();
        return open(&WayKey::Password { text, key_file });
    }
    if let Some(key) = way.get("recovery_key") {
        return open(&WayKey::Recovery(&secret(key)));
    }
    open(&WayKey::KeyFile(&key_file.unwrap_or_default()))
}

#[test]
fn ways() {
    let (mut opened, mut not_tried) = (0, 0);
    for v in of_set("next", "ways") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        if i.get("files").is_some() {
            continue;
        }
        let ring = ring_of([&i["identity"]]);
        let hash = hash_in_name(&e["file_name"], ".clw").unwrap();
        let bytes = hex(&e["ways_file"]);
        let file = WaysFile::read(&bytes, &hash, &array(&i["vault_id"]), &ring).unwrap();
        assert_eq!(file.hash, array(&e["hash"]), "{name}");
        assert_eq!(file.member, array(&e["member_id"]), "{name}");
        if let Some(count) = e.get("replaces_count") {
            assert_eq!(file.replaces.len() as u64, count.as_u64().unwrap());
        } else {
            let replaces = sorted(list(&i["replaces"]).iter().map(array));
            assert_eq!(file.replaces[..], replaces, "{name}");
        }

        let expected = list(&e["ways"]);
        assert_eq!(file.ways().len(), expected.len(), "{name}");
        for (at, (way, e)) in file.ways().zip(expected).enumerate() {
            let is_tried = !matches!(way.kind(), WayKind::Unknown | WayKind::NotForTheOwner);
            assert_eq!(e["tried"], is_tried, "{name}: {at}");
            // The cases that are only read have one key for all their ways.
            let (key, opens) = match (i.get("ways"), e.get("opens")) {
                (Some(ways), None) => (&ways[at], is_tried),
                (None, Some(opens)) => (i, opens.as_bool().unwrap()),
                _ => {
                    // It would take 4 GiB, which nobody has to allow.
                    let password = WayKey::Password {
                        text: "",
                        key_file: None,
                    };
                    let result = way.open(&password, 1 << 21).err().unwrap();
                    let too_much = is_tried.then_some(FormatError::ExcessiveKdfParams);
                    assert_eq!(result, too_much.unwrap_or(FormatError::AuthFailed));
                    continue;
                }
            };
            let result = with_key(key, |key| way.open(key, 65_536));
            match result {
                Ok(result) => {
                    assert!(opens, "{name}: {at}");
                    assert_eq!(result.seed().expose(), &array(&i["identity"]), "{name}");
                    opened += 1;
                }
                Err(error) => {
                    assert!(!opens, "{name}: {at}");
                    assert_eq!(error, FormatError::AuthFailed, "{name}: {at}");
                    not_tried += 1;
                }
            }
        }
    }
    assert!(opened > 20 && not_tried > 20, "{opened} {not_tried}");
}

#[test]
fn ways_of_several_files() {
    let mut cases = 0;
    for v in of_set("next", "ways") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let Some(files) = i.get("files") else {
            continue;
        };
        cases += 1;
        let ring = ring_of(list(&i["identities"]));
        // What cannot be read is as good as not there.
        let mut files: Vec<WaysFile> = (list(files).iter())
            .filter_map(|file| {
                let hash = hash_in_name(&file["file_name"], ".clw").unwrap();
                let bytes = hex(&file["ways_file"]);
                WaysFile::read(&bytes, &hash, &array(&i["vault_id"]), &ring).ok()
            })
            .collect();
        let expected: Vec<[u8; 32]> = list(&e["in_use"]).iter().map(array).collect();
        for _ in 0..2 {
            let in_use = ways_in_use(&files, &array(&i["member_id"]));
            let in_use = sorted(in_use.iter().map(|file| file.hash));
            assert_eq!(in_use, expected, "{name}");
            files.reverse();
        }
    }
    assert_eq!(cases, 6);
}

#[test]
fn invitation_requests() {
    for v in of_set("next", "request") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let storage_id = array(&i["vault_id"]);
        let bytes = hex(&e["request"]);
        let stem = e["file_name"].as_str().unwrap();
        let stem = stem.strip_suffix(".clq").unwrap();
        let request = people::Request::read(&bytes, &storage_id, stem).unwrap();
        assert_eq!(request.stem(), stem, "{name}");
        assert_eq!(request.storage_id, storage_id, "{name}");
        assert_eq!(request.keys.id(), &array(&e["member_id"]), "{name}");
        let created_ms = i["created_ms"].as_u64().unwrap();
        assert_eq!(request.created_ms, created_ms, "{name}");
        let asked = i["name_utf8"].as_str().map(|_| text(&i["name_utf8"]));
        assert_eq!(request.name, asked, "{name}");
        let ways = i["ways_file"].as_str().map(|_| hex(&i["ways_file"]));
        let carried = request.ways.as_ref().map(|file| &file.bytes);
        assert_eq!(carried, ways.as_ref(), "{name}");
        let print = request.fingerprint();
        assert_eq!(e["words"], fingerprint_words(&print), "{name}");
        assert_eq!(e["link"], fingerprint_link(&print), "{name}");

        // The one who asks writes the same bytes.
        let me = identity(&i["identity"]);
        let (name, ways) = (asked.as_deref(), ways.as_deref());
        let made = people::Request::make(&me, &storage_id, created_ms, name, ways);
        assert!(made.unwrap() == (bytes, request));
    }
}

/// The ways of the one who asks can be too long for a request.
#[test]
fn request_over_the_limit_is_not_made() {
    let all = of_set("next", "request");
    let i = &all.iter().find(|v| v["name"] == "largest").unwrap()["inputs"];
    let (me, ways) = (identity(&i["identity"]), hex(&i["ways_file"]));
    let make =
        |name| people::Request::make(&me, &array(&i["vault_id"]), 0, name, Some(&ways)).map(drop);
    assert_eq!(make(None), Ok(()));
    // One byte more.
    assert_eq!(make(Some("A")), Err(FormatError::TooLarge));
}

#[test]
fn invalid_files_of_access() {
    let mut opened = 0;
    for v in of_set("next", "invalid") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let ring = ring_of(i.get("signer_identity"));
        let (file_name, storage) = (&i["file_name"], &i["vault_id"]);
        let change = || match i.get("zeros") {
            Some(zeros) => vec![0; zeros.as_u64().unwrap() as usize],
            None => hex(&i["change"]),
        };
        let result = match i["operation"].as_str().unwrap() {
            "decode_change" => read_change(&change(), file_name, storage, &ring).map(drop),
            "decode_ways" => hash_in_name(file_name, ".clw").and_then(|name| {
                let bytes = hex(&i["ways_file"]);
                WaysFile::read(&bytes, &name, &array(storage), &ring).map(drop)
            }),
            "decode_request" => {
                let stem = file_name.as_str().unwrap().strip_suffix(".clq").unwrap();
                let bytes = hex(&i["request"]);
                people::Request::read(&bytes, &array(storage), stem).map(drop)
            }
            "open_change" => {
                let (file, change) = read_change(&change(), file_name, storage, &ring).unwrap();
                let results = open_change(&file, &change, i);
                assert_eq!(results.0, e["root"], "{name}");
                assert_eq!(results.1, e["older"], "{name}");
                opened += 1;
                continue;
            }
            other => panic!("unknown operation {other}"),
        };
        let error = format!("{:?}", result.expect_err("must be rejected"));
        assert_eq!(e["error"], error, "{name}");
    }
    assert_eq!(opened, 10);
}

/// The roots of a change in the words of the vectors.
fn open_change(file: &ChangeFile, change: &Change, i: &Value) -> (String, Value) {
    let words = |root: &Secret<32>| HEXLOWER.encode(root.expose());
    let root = match change.open_root(file, &identity(&i["identity"])) {
        Ok(root) => root.expect("there is a wrapping"),
        Err(error) => return (format!("{error:?}"), Value::Null),
    };
    let check = |id: &[u8; 32]| {
        let mut older = list(&i["older"]).iter();
        let older = older.find(|o| array::<32>(&o["change"]) == *id).unwrap();
        older["check"].as_str().map(|_| array(&older["check"]))
    };
    let older = match change.open_older_roots(file, &root, check) {
        Ok(older) => older
            .iter()
            .map(|(_, older)| match older {
                OlderRoot::Right(root) => words(root),
                OlderRoot::Wrong => "AuthFailed".into(),
                OlderRoot::NotHere => "unchecked".into(),
            })
            .collect(),
        Err(error) => vec![format!("{error:?}"); change.older.len()],
    };
    (words(&root), older.into())
}

/// A change of `sets.json`.
struct GivenChange {
    hash: Id,
    signer: Id,
    people: Vec<About>,
    known: HashList,
    older: HashList,
    to: HashList,
    broken_for: HashList,
    sealed_opens: bool,
}

impl GivenChange {
    fn read(v: &Value) -> GivenChange {
        let hashes = |v: &Value| list(v).iter().map(numbered_hash).collect();
        let ids = |v: &Value| list(v).iter().map(numbered_person).collect();
        let people = list(&v["people"]).iter().map(|about| About {
            who: numbered_person(&about["who"]),
            role: Role::try_from(about["role"].as_u64().unwrap()).unwrap(),
            files: about.get("files").map(hashes),
            mark: about.get("mark").is_some(),
        });
        GivenChange {
            hash: numbered_hash(&v["hash"]),
            signer: numbered_person(&v["signer"]),
            people: people.collect(),
            known: hashes(&v["known"]),
            older: hashes(&v["older"]),
            to: ids(&v["to"]),
            broken_for: v.get("broken_for").map(ids).unwrap_or_default(),
            sealed_opens: v.get("sealed_opens").is_none(),
        }
    }

    fn facts(&self) -> Facts<'_> {
        Facts {
            hash: self.hash,
            signer: self.signer,
            people: &self.people,
            known: &self.known,
            older: &self.older,
            to: &self.to,
        }
    }
}

fn numbered_hash(v: &Value) -> Id {
    let mut id = [0; 32];
    id[24..].copy_from_slice(&v.as_u64().unwrap().to_be_bytes());
    id
}

/// The number is in the first half, since that of the Owner names the storage.
fn numbered_person(v: &Value) -> Id {
    let mut id = numbered_hash(v);
    id.rotate_left(16);
    id
}

/// The changes that `me` can open: a wrapping or a list of older roots is used
/// only out of a change that is kept.
fn opens(view: &View, changes: &[GivenChange], me: &Id) -> BTreeSet<Id> {
    let mut open = BTreeSet::new();
    let kept = || changes.iter().filter(|one| view.is_kept(&one.hash));
    for change in kept() {
        if change.to.contains(me) && !change.broken_for.contains(me) {
            open.insert(change.hash);
        }
    }
    let mut before = 0;
    while open.len() != before {
        before = open.len();
        for change in kept().filter(|one| one.sealed_opens) {
            if open.contains(&change.hash) {
                open.extend(change.older.iter().filter(|older| view.is_here(older)));
            }
        }
    }
    open
}

/// What a view says, as the vectors write it. `person` and `hash` are the
/// names that they give to people and to changes and files.
fn said_by(
    view: Option<&View>,
    changes: &[Facts],
    files: &[FileRef],
    opens: impl Fn(&View, &Id) -> BTreeSet<Id>,
    person: impl Fn(&Id) -> Value,
    hash: impl Fn(&Id) -> Value,
) -> Value {
    let people = |ids: BTreeSet<Id>| ids.iter().map(&person).collect::<Value>();
    let hashes = |ids: BTreeSet<Id>| ids.iter().map(&hash).collect::<Value>();
    let those = |is_so: fn(&View, &Id) -> bool| -> BTreeSet<Id> {
        let all = changes.iter().map(|change| change.hash);
        all.filter(|change| view.is_some_and(|view| is_so(view, change)))
            .collect()
    };
    let here = those(View::is_here);
    let mut everybody: BTreeSet<Id> = files.iter().map(|file| file.signer).collect();
    for change in changes.iter().filter(|change| here.contains(&change.hash)) {
        everybody.insert(change.signer);
        everybody.extend(change.people.iter().map(|about| about.who));
        everybody.extend(change.to.iter());
    }
    let mut missing: BTreeMap<Id, [BTreeSet<Id>; 2]> = BTreeMap::new();
    if let Some(view) = view {
        for (by, names) in view.changes_naming_missing() {
            for change in names {
                missing.entry(*change).or_default()[0].insert(*by);
            }
        }
        for (file, change) in view.files_naming_missing() {
            missing.entry(*change).or_default()[1].insert(*file);
        }
        let kept: Vec<Id> = view.kept().copied().collect();
        assert_eq!(kept.len(), those(View::is_kept).len());
        assert!(kept.iter().all(|change| view.is_kept(change)));
    }
    let missing = missing.into_iter().map(|(change, [changes, files])| {
        json!({"change": hash(&change), "changes": hashes(changes), "files": hashes(files)})
    });
    let holders = here.iter().map(|change| {
        let who = view.unwrap().holders(change);
        json!({"change": hash(change), "who": people(who)})
    });
    let one = |who: &Id| {
        let role = view.map_or(Role::Nobody, |view| view.role(who));
        let open = view.map(|view| opens(view, who)).unwrap_or_default();
        let mut one = json!({"who": person(who), "role": role as u64});
        if let Some(view) = view
            && role > Role::Nobody
        {
            let can_open = |change: &Id| open.contains(change);
            let root = view.root_to_write(can_open);
            one["root_to_write"] = root.as_ref().map_or(Value::Null, &hash);
            let makes_one = role >= Role::Admin && view.needs_new_root(can_open);
            one["makes_a_root"] = makes_one.into();
        }
        one["opens"] = hashes(open);
        one
    };
    let counting = files.iter().filter(|file| {
        let view = view.as_ref();
        view.is_some_and(|view| view.accepts(&file.signer, &file.hash))
    });
    let unheard = view
        .map(View::unheard)
        .unwrap_or_default()
        .iter()
        .map(|asked| {
            let mut one = json!({
                "by": person(&asked.admin),
                "who": person(&asked.who),
                "role": asked.wanted as u64,
                "now": asked.now as u64,
                "changes": asked.changes.iter().map(&hash).collect::<Value>(),
            });
            let view = view.expect("somebody is asked");
            if let Some(files) = view.files_that_stay_by(asked, files) {
                one["files"] = files.iter().map(&hash).collect();
            }
            one
        });
    json!({
        "unheard": unheard.collect::<Value>(),
        "here": hashes(here.clone()),
        "counts": hashes(those(View::counts)),
        "kept": hashes(those(View::is_kept)),
        "files": hashes(counting.map(|file| file.hash).collect()),
        "marked": people(view.into_iter().flat_map(View::marked).collect()),
        "missing": missing.collect::<Value>(),
        "holders": holders.collect::<Value>(),
        "people": everybody.iter().map(one).collect::<Value>(),
    })
}

/// `items` in the order in which they arrive the other time.
fn in_other_order<T: Clone>(items: &[T], order: &Value) -> Vec<T> {
    let places = list(order).iter().map(|at| at.as_u64().unwrap() as usize);
    places.map(|at| items[at].clone()).collect()
}

#[test]
fn sets() {
    let number = |id: &[u8]| Value::from(u64::from_be_bytes(id.try_into().unwrap()));
    let mut wrong = Vec::new();
    for v in of_set("next", "sets") {
        let (i, mut expected, name) = (&v["inputs"], v["expected"].clone(), &v["name"]);
        let fields = expected.as_object_mut().unwrap();
        fields.remove("digest");
        // Needs a change that takes something back, see the tests of `make`.
        fields.remove("next_files_without");
        let storage_id = numbered_person(&i["owner"])[..16].try_into().unwrap();
        let changes: Vec<_> = list(&i["changes"]).iter().map(GivenChange::read).collect();
        let facts: Vec<Facts> = changes.iter().map(GivenChange::facts).collect();
        let files = list(&i["files"]).iter().map(|file| FileRef {
            hash: numbered_hash(&file["hash"]),
            signer: numbered_person(&file["signer"]),
            root: numbered_hash(&file["root"]),
        });
        let files: Vec<FileRef> = files.collect();

        let view = View::new(&storage_id, facts.clone(), &files);
        let order = &i["other_order"];
        let other = View::new(
            &storage_id,
            in_other_order(&facts, &order["changes"]),
            &in_other_order(&files, &order["files"]),
        );
        assert_eq!(view, other, "{name}");
        let mut said = said_by(
            view.as_ref(),
            &facts,
            &files,
            |view, me| opens(view, &changes, me),
            |id| number(&id[8..16]),
            |id| number(&id[24..]),
        );
        let numbers =
            |hashes: &HashList| -> Value { hashes.iter().map(|id| number(&id[24..])).collect() };
        if expected.get("next_files").is_some() {
            let view = view.as_ref().unwrap();
            let entries = facts.iter().flat_map(|change| change.people);
            let everybody = entries.map(|about| about.who);
            let everybody = everybody.chain(files.iter().map(|file| file.signer));
            let everybody: BTreeSet<Id> = everybody.collect();
            let others = everybody.iter().filter(|who| view.role(who) < Role::Owner);
            let next = others.map(|who| {
                let files = view.files_that_stay(who, &files);
                json!({"who": number(&who[8..16]), "files": numbers(&files)})
            });
            said["next_files"] = next.collect();
        }
        if expected.get("next_changes").is_some() {
            let view = view.as_ref().unwrap();
            let next = view.members().filter(|(_, role)| *role >= Role::Admin);
            let next = next.map(|(who, _)| {
                let open = opens(view, &changes, &who);
                let none = BTreeSet::new();
                let next = view.knowledge(|change| open.contains(change), &none, &none);
                json!({
                    "who": number(&who[8..16]),
                    "known": numbers(&next.known),
                    "older": numbers(&next.older),
                })
            });
            said["next_changes"] = next.collect();
        }
        if said != expected {
            wrong.push(format!("{name}\n  {said}\n  {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}

/// The changes that are here after the files have arrived in this order, with
/// the keys that they bring.
fn read_in(files: &[&Value], storage_id: &Value) -> (KeyRing, BTreeMap<Id, Change>) {
    let mut ring = KeyRing::default();
    let mut here = BTreeMap::new();
    let mut waiting = files.to_vec();
    let mut before = usize::MAX;
    while waiting.len() != before {
        before = waiting.len();
        waiting.retain(|v| {
            let read = read_change(&hex(&v["change"]), &v["file_name"], storage_id, &ring);
            match read {
                Ok((_, change)) if ring.add(&change) => {
                    here.insert(change.hash, change);
                    false
                }
                Ok(_) | Err(FormatError::UnknownSigner) => true,
                Err(error) => panic!("{}: {error}", v["file_name"]),
            }
        });
    }
    assert!(waiting.is_empty());
    (ring, here)
}

#[test]
fn signed_sets() {
    for v in of_set("next", "signed-sets") {
        let (i, mut expected, name) = (&v["inputs"], v["expected"].clone(), &v["name"]);
        let roots = expected.as_object_mut().unwrap().remove("roots").unwrap();
        let roots: BTreeMap<Id, Value> = (list(&roots).iter())
            .map(|root| (array(&root["change"]), root["root"].clone()))
            .collect();
        let storage_id = array(&i["vault_id"]);
        let arrived: Vec<&Value> = list(&i["changes"]).iter().collect();
        let headers: Vec<&Value> = list(&i["files"]).iter().collect();
        let order = &i["other_order"];

        let read = |arrived: &[&Value], headers: &[&Value]| {
            let (ring, here) = read_in(arrived, &i["vault_id"]);
            let files = headers.iter().map(|header| {
                let entry = EntryFile::decode(&hex(header)).unwrap();
                let header = &entry.header;
                let keys = ring.get(&header.signer).unwrap();
                verify_header(header, &storage_id, &entry.signature, keys.signing()).unwrap();
                FileRef {
                    hash: header.hash(),
                    signer: header.signer,
                    root: header.root,
                }
            });
            let files: Vec<FileRef> = files.collect();
            let facts = here.values().map(Facts::from);
            let view = View::new(&storage_id, facts, &files).unwrap();
            (view, here, files)
        };
        let (view, here, files) = read(&arrived, &headers);
        let (other, ..) = read(
            &in_other_order(&arrived, &order["changes"]),
            &in_other_order(&headers, &order["files"]),
        );
        assert_eq!(view, other, "{name}");

        let identities: Vec<Identity> = list(&i["identities"]).iter().map(identity).collect();
        let bytes: BTreeMap<Id, Vec<u8>> = (arrived.iter())
            .map(|v| {
                let hash = hash_in_name(&v["file_name"], ".clc").unwrap();
                let file = [&[0xaa; ChangeFile::ROOM_IN_FRONT], &hex(&v["change"])[..]].concat();
                (hash, file)
            })
            .collect();
        // What really opens, and to the right root.
        let opens = |view: &View, me: &Id| {
            let Some(me) = identities.iter().find(|one| one.id() == *me) else {
                // Nobody has keys for an identifier that only begins like the Owner's.
                assert!(me[..16] == storage_id && view.role(me) == Role::Nobody);
                return BTreeSet::new();
            };
            let read = |change: &Id| Some(bytes[change].clone());
            let open = open_roots(view, &here, &[me], read);
            for change in open.changes() {
                let root = open.root(change).unwrap();
                assert_eq!(root.expose(), &array(&roots[change]), "{name}");
            }
            assert!(open.locked().is_empty() && open.unread().is_empty());
            open.changes().copied().collect()
        };
        let facts: Vec<Facts> = here.values().map(Facts::from).collect();
        let hex = |id: &Id| Value::from(HEXLOWER.encode(id));
        let mut said = said_by(Some(&view), &facts, &files, opens, hex, hex);
        // What an identifier without keys can open cannot be tried.
        let has_keys = |who: &Value| identities.iter().any(|one| hex(&one.id()) == *who);
        for people in [&mut said["people"], &mut expected["people"]] {
            for one in people.as_array_mut().unwrap() {
                if !has_keys(&one["who"]) {
                    one.as_object_mut().unwrap().remove("opens");
                }
            }
        }
        assert_eq!(said, expected, "{name}");
    }
}
