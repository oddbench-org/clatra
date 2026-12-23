use std::{collections::BTreeMap, fs, path::Path, process::Command};

use clatra_format_ref::{
    FormatError, Secret,
    blocks::open_block,
    config::{Config, Trust, verify_successor},
    entry::{EntryFile, open_entry, open_meta},
    fingerprint::{fingerprint_bytes, fingerprint_link, fingerprint_words, parse_fingerprint},
    header::{VERIFYING_KEY_LEN, VerifyingKey, unwrap_file_key, verify_ed25519, verify_header},
    keys::{RootKeys, derive_epoch_keys},
    names::{decrypt_name, encrypt_name, shorten},
    request::{Request, open_request},
    slots::{Identity, KemPublicKey, SlotPayload},
    xwing,
};
use data_encoding::HEXLOWER;
use serde_json::Value;
use sha2::{Digest, Sha256};

const FILES: [&str; 8] = [
    "blocks", "config", "header", "invalid", "keys", "names", "request", "slots",
];

/// What the storage does not use yet, see `vectors/next`.
const NEXT: [&str; 3] = ["ed25519", "keys", "xwing"];

fn stored(set: &str) -> BTreeMap<String, Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    read_dir(&dir.join(set))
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
    of_set("v1", module)
}

fn next(module: &str) -> Vec<Value> {
    of_set("next", module)
}

fn of_set(set: &str, module: &str) -> Vec<Value> {
    serde_json::from_slice(&stored(set)[&format!("{module}.json")]).unwrap()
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
fn vectors_are_current() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("vectors");
    let _ = fs::remove_dir_all(&dir);
    let status = Command::new(env!("CARGO_BIN_EXE_emit-vectors"))
        .args([dir.join("v1"), dir.join("next")])
        .status()
        .unwrap();
    assert!(status.success());
    for set in ["v1", "next"] {
        let (fresh, stored) = (read_dir(&dir.join(set)), stored(set));
        assert!(fresh.keys().eq(stored.keys()), "{set}");
        for (name, bytes) in &fresh {
            assert!(bytes == &stored[name], "{set}/{name} is out of date");
        }
    }
}

#[test]
fn vectors_cover_all_modules() {
    let names: Vec<String> = stored("v1").into_keys().collect();
    assert_eq!(names, FILES.map(|f| format!("{f}.json")));
    let names: Vec<String> = stored("next").into_keys().collect();
    assert_eq!(names, NEXT.map(|f| format!("{f}.json")));
    for v in NEXT.into_iter().flat_map(next) {
        assert!(v["name"].is_string() && v["inputs"].is_object() && v["expected"].is_object());
    }
    for module in FILES {
        let vectors = vectors(module);
        assert!(vectors.len() >= 2, "{module}");
        for v in &vectors {
            assert!(v["name"].is_string() && v["inputs"].is_object() && v["expected"].is_object());
        }
        let suites: Vec<_> = vectors
            .iter()
            .filter_map(|v| v["inputs"]["suite"].as_u64())
            .collect();
        assert!(suites.iter().all(|id| *id == 2), "{module}");
        if ["blocks", "config", "header", "keys", "slots"].contains(&module) {
            assert!(!suites.is_empty(), "{module}");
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
        let opened = open_block(&key, &array(&i["file_id"]), index, &hex(&e["sealed"]));
        assert_eq!(opened, Ok(hex(&i["plaintext"])), "{}", v["name"]);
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
fn names_are_made_and_read() {
    for v in vectors("names") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let key = secret(&i["name_key"]);
        let root = RootKeys::of(&secret(&i["root"]), &array(&i["vault_id"]));
        assert_eq!(root.name_key.expose(), key.expose());
        let dir = array(&i["parent_dir_id"]);
        let encrypted = e["encrypted"].as_str().unwrap();
        let made = encrypt_name(&key, &dir, &text(&i["name_utf8"]));
        if i["only_read"] == true {
            assert_eq!(made, Err(FormatError::InvalidName), "{name}");
        } else {
            assert_eq!(made.as_deref(), Ok(encrypted), "{name}");
        }
        let read = decrypt_name(&key, &dir, encrypted).unwrap();
        assert_eq!(e["normalized"], read, "{name}");
        assert_eq!(e["shortened"].as_str(), shorten(encrypted).as_deref());
    }
}

#[test]
fn headers_are_read() {
    let mut entries = 0;
    for v in vectors("header") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let Some(file) = e.get("file") else { continue };
        entries += 1;
        let entry = EntryFile::decode(&hex(file)).unwrap();
        assert_eq!(entry.encode(), hex(file), "{name}");
        let h = &entry.header;
        assert_eq!(h.encode(), hex(&e["header"]), "{name}");
        assert_eq!(h.hash(), array(&e["header_hash"]), "{name}");
        assert_eq!(h.hash(), *Sha256::digest(hex(&e["header"])));
        assert_eq!(h.root, array(&i["change"]), "{name}");
        // An array of twelve fields, beginning with the suite.
        assert_eq!(hex(&e["header"])[..2], [0x8c, 2], "{name}");

        let vault_id = array(&i["vault_id"]);
        let vk = VerifyingKey::decode(&hex(&e["verifying_key"])).unwrap();
        assert_eq!(verify_header(h, &vault_id, &entry.signature, &vk), Ok(()));
        let full = i["encrypted_name"].as_str().unwrap();
        let on_disk = shorten(full).unwrap_or(full.into());
        let place = entry.check_place(&array(&i["parent_dir_id"]), &on_disk);
        assert_eq!(place, Ok(full), "{name}");

        let keys = RootKeys::of(&secret(&i["root"]), &vault_id);
        assert_eq!(keys.file_wrap.expose(), &array(&e["file_wrap"]), "{name}");
        let key = unwrap_file_key(&keys, &h.file_id, &h.wrapped_file_key).unwrap();
        assert_eq!(key.expose(), &array(&i["file_key"]), "{name}");
        let meta = open_meta(&key, &h.file_id, h.kind, &h.meta_enc).unwrap();
        assert_eq!(meta.kind(), h.kind, "{name}");
    }
    assert_eq!(entries, 3);
}

/// What the present configuration derives, until the switch.
#[test]
fn keys_of_epochs() {
    let mut epochs = 0;
    for v in vectors("keys") {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let Some(epoch) = i.get("epoch") else {
            continue;
        };
        epochs += 1;
        let epoch = epoch.as_u64().unwrap().try_into().unwrap();
        let k = derive_epoch_keys(&secret(&i["root"]), &array(&i["vault_id"]), epoch);
        assert_eq!(k.config_mac.expose(), &array(&e["config_mac"]));
        assert_eq!(k.epoch_chain.expose(), &array(&e["epoch_chain"]));
    }
    assert_eq!(epochs, 3);
}

#[test]
fn keys_of_roots() {
    let vectors = next("keys");
    assert_eq!(vectors.len(), 2);
    for v in vectors {
        let (i, e) = (&v["inputs"], &v["expected"]);
        let keys = RootKeys::of(&secret(&i["root"]), &array(&i["vault_id"]));
        assert_eq!(keys.file_wrap.expose(), &array(&e["file_wrap"]));
        assert_eq!(keys.older_roots.expose(), &array(&e["older_roots"]));
        assert_eq!(keys.name_key.expose(), &array(&e["name_key"]));
        assert_eq!(keys.check, array(&e["check"]));
    }
}

/// Shared secret, `H(public key)` and `H(kem_ct)` of the three cases in the
/// appendix of draft-connolly-cfrg-xwing-kem-11, taken from its text.
const DRAFT: [[&str; 3]; 3] = [
    [
        "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
        "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
        "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33",
    ],
    [
        "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
        "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
        "1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
    ],
    [
        "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
        "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
        "d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
    ],
];

/// Checks each case with the construction as the text has it, and with the
/// library that opens the slots.
#[test]
fn xwing_cases() {
    use x_wing::{Decapsulate, Decapsulator, KeyExport};
    let digest = |v: &Value| HEXLOWER.encode(&Sha256::digest(hex(v)));
    let vectors = next("xwing");
    for (v, [shared, public_key, kem_ct]) in vectors.iter().zip(DRAFT) {
        let e = &v["expected"];
        assert!(v["name"].as_str().unwrap().starts_with("draft-"));
        assert_eq!(e["shared"], shared);
        assert_eq!(digest(&e["public_key"]), public_key);
        assert_eq!(digest(&e["kem_ct"]), kem_ct);
    }
    let (mut refused, mut zeros) = (0, 0);
    for v in vectors {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        if let Some(error) = e.get("error") {
            refused += 1;
            let public_key = hex(&i["public_key"]);
            let result = KemPublicKey::decode(&public_key).expect_err("must be refused");
            assert_eq!(*error, format!("{result:?}"), "{name}");
            assert_eq!(
                xwing::encapsulate(&public_key, &[0; 64]).err(),
                Some(result)
            );
            continue;
        }
        zeros += u32::from(array(&e["ss_x"]) == [0u8; 32]);
        let shared: [u8; 32] = array(&e["shared"]);
        if let Some(randomness) = i.get("randomness") {
            let public_key = hex(i.get("public_key").unwrap_or(&e["public_key"]));
            assert_eq!(
                KemPublicKey::decode(&public_key).unwrap().encode(),
                public_key
            );
            let (kem_ct, by_library) = x_wing::EncapsulationKey::try_from(&public_key[..])
                .unwrap()
                .encapsulate_deterministic(&array(randomness).into());
            assert_eq!(kem_ct.to_vec(), hex(&e["kem_ct"]), "{name}");
            assert_eq!(by_library[..], shared, "{name}");
            let made = xwing::encapsulate(&public_key, &array(randomness)).unwrap();
            assert_eq!(made.kem_ct(), hex(&e["kem_ct"]), "{name}");
            assert_eq!(made.shared, shared, "{name}");
        }
        if let Some(seed) = i.get("seed") {
            let kem_ct = array(i.get("kem_ct").unwrap_or(&e["kem_ct"]));
            let secret = x_wing::DecapsulationKey::from(array::<32>(seed));
            let public_key = secret.encapsulation_key().to_bytes();
            assert_eq!(public_key.to_vec(), hex(&e["public_key"]), "{name}");
            assert_eq!(secret.decapsulate(&kem_ct.into())[..], shared, "{name}");
            let opened = xwing::decapsulate(&array(seed), &kem_ct);
            assert_eq!(opened.shared, shared, "{name}");
            assert_eq!(opened.ss_m, array(&e["ss_m"]), "{name}");
            assert_eq!(opened.ss_x, array(&e["ss_x"]), "{name}");
        }
    }
    assert_eq!((refused, zeros), (2, 2));
}

#[test]
fn ed25519_cases() {
    // Any 1952 bytes are a public key of ML-DSA-65.
    let whole_key = |ed25519: &[u8]| {
        let mut key = vec![0; VERIFYING_KEY_LEN - 32];
        key.extend(ed25519);
        key
    };
    let vectors = next("ed25519");
    assert_eq!(vectors.len(), 10);
    for v in vectors {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let public_key: [u8; 32] = array(&i["public_key"]);
        let decoded = VerifyingKey::decode(&whole_key(&public_key));
        let verified = verify_ed25519(&public_key, &hex(&i["message"]), &array(&i["signature"]));
        if e["key"] == "bad" {
            assert_eq!(decoded, Err(FormatError::Malformed), "{name}");
            assert_eq!(verified, Err(FormatError::Malformed), "{name}");
            assert!(e.get("signature").is_none(), "{name}");
            continue;
        }
        assert_eq!(e["key"], "good", "{name}");
        assert_eq!(decoded.unwrap().encode(), whole_key(&public_key));
        let expected = match e["signature"].as_str().unwrap() {
            "valid" => Ok(()),
            "invalid" => Err(FormatError::BadSignature),
            other => panic!("{other}"),
        };
        assert_eq!(verified, expected, "{name}");
    }
}

#[test]
fn requests_and_fingerprints() {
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
    let print = vectors("slots")
        .into_iter()
        .find(|v| v["name"] == "fingerprint");
    let (i, e) = (
        &print.as_ref().unwrap()["inputs"],
        &print.as_ref().unwrap()["expected"],
    );
    let identity = Identity::from_seed(&Secret::from_bytes(array(&i["identity"])));
    let (kem, vk) = (identity.kem.public_key(), identity.signing.verifying_key());
    let print = fingerprint_bytes(&kem, &vk);
    assert_eq!(e["words"], fingerprint_words(&print));
    assert_eq!(e["link"], fingerprint_link(&print));
    for form in ["fingerprint", "words", "link"] {
        let text = e[form].as_str().unwrap();
        assert_eq!(parse_fingerprint(text), Ok(print), "{form}");
        assert_eq!(parse_fingerprint(&text.to_lowercase()), Ok(print));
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
                &secret(&i["root"]),
                &array(&i["dir_id"]),
                i["disk_name"].as_str().unwrap(),
                &hex(&i["file"]),
            )
            .map(drop),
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

/// The new form of the header is refused for its form and nothing else.
#[test]
fn headers_of_another_form_are_refused() {
    let named = |name: &str| {
        let found = vectors("invalid").into_iter().find(|v| v["name"] == name);
        found.unwrap_or_else(|| panic!("{name} is missing"))
    };
    for name in [
        "header-from-before",
        "root-of-31-bytes",
        "root-of-33-bytes",
        "header-missing-field",
        "header-extra-field",
    ] {
        let v = named(&format!("decode-entry-{name}"));
        assert_eq!(v["inputs"]["operation"], "decode_entry");
        assert_eq!(v["expected"]["error"], "Malformed", "{name}");
    }
    for name in ["future-epoch", "root-of-no-epoch"] {
        let v = named(&format!("open-entry-{name}"));
        assert_eq!(v["expected"]["error"], "EpochRollback", "{name}");
    }
}
