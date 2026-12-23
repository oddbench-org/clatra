use std::{collections::BTreeMap, fs, path::Path, process::Command};

use clatra_format_ref::{
    FormatError, Secret,
    blocks::open_block,
    change_set::{Body, ChangeFile, OlderRoot, PublicKeys, read_change},
    config::{Config, Trust, verify_successor},
    entry::{EntryFile, open_entry, open_meta},
    fingerprint::{
        fingerprint_bytes, fingerprint_groups, fingerprint_link, fingerprint_words,
        parse_fingerprint,
    },
    header::{VERIFYING_KEY_LEN, VerifyingKey, unwrap_file_key, verify_ed25519, verify_header},
    invitation_request::{InvitationRequest, read_invitation_request},
    keys::{RootKeys, derive_epoch_keys},
    names::{decrypt_name, encrypt_name, shorten},
    request::{Request, open_request},
    slots::{Identity, KemPublicKey, SlotPayload},
    ways::{
        Way, WayFields, WaysFile, files_in_use, open_key_file_way, open_password_way,
        open_recovery_way, parse_recovery_key, read_ways, recovery_key_text,
    },
    xwing,
};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

const FILES: [&str; 8] = [
    "blocks", "config", "header", "invalid", "keys", "names", "request", "slots",
];

/// What the storage does not use yet, see `vectors/next`.
const NEXT: [&str; 9] = [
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

fn identity(v: &Value) -> Identity {
    Identity::from_seed(&secret(v))
}

fn list(v: &Value) -> Vec<[u8; 32]> {
    v.as_array().unwrap().iter().map(array).collect()
}

/// The lists that went into a case are in order, except where a maker has to
/// put them in order.
fn in_order<T: Ord>(mut given: Vec<T>, name: &Value) -> Vec<T> {
    let sorted = given.is_sorted();
    if name == "inputs-not-in-order" {
        assert!(!sorted, "{name}");
        given.sort();
    } else {
        assert!(sorted, "{name}");
    }
    given
}

/// The name of a file without its extension.
fn stem<'a>(v: &'a Value, extension: &str) -> &'a str {
    v.as_str().unwrap().strip_suffix(extension).unwrap()
}

/// `KDF`, written once more.
fn kdf(salt: &[u8], ikm: &[u8], label: &str, context: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 32];
    let info = [label.as_bytes(), context].concat();
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand(&info, &mut out)
        .unwrap();
    out
}

/// Whose keys are known because another file gives them.
fn known_keys(v: &Value) -> Vec<PublicKeys> {
    v.as_str()
        .map(|_| PublicKeys::of(&identity(v)))
        .into_iter()
        .collect()
}

#[test]
fn changes_are_read() {
    for v in next("config") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let (file, vault_id) = (hex(&e["change"]), array::<16>(&i["vault_id"]));
        let file_name = stem(&e["file_name"], ".clc");
        assert_eq!(*Sha256::digest(&file), array::<32>(&e["hash"]), "{name}");
        assert_eq!(e["hash"], file_name, "{name}");
        let change = read_change(
            &file,
            file_name,
            &vault_id,
            &known_keys(&i["signer_identity"]),
        );
        let change = change.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(change.hash, array(&e["hash"]), "{name}");
        assert_eq!(change.signer, array(&e["signer"]), "{name}");
        assert_eq!(change.signer, identity(&i["signer_identity"]).id());

        // The keys of the signer can be in the change itself.
        let alone = read_change(&file, file_name, &vault_id, &[]);
        if list(&e["people"]).contains(&change.signer) {
            assert_eq!(alone.as_ref(), Ok(&change), "{name}");
        } else {
            assert_eq!(alone, Err(FormatError::UnknownSigner), "{name}");
        }

        // What is read gives the same bytes when it is written.
        let outer = ChangeFile::decode(&file).unwrap();
        assert_eq!(outer.encode(), file, "{name}");
        let body = Body::decode(&outer.body, &vault_id, &outer.signer).unwrap();
        assert_eq!(body, change.body, "{name}");
        assert_eq!(body.encode(), outer.body, "{name}");
        let message = hex(&e["message"]);
        let fields = message.strip_prefix(b"clatra/v1/sign-config").unwrap();
        // An array of four fields instead of five, and no signature.
        assert_eq!(fields[0], 0x84, "{name}");
        assert_eq!(fields[1..], file[1..fields.len()], "{name}");
        assert_eq!(file.len(), fields.len() + 3 + 3373, "{name}");

        // Everything in the body is what went into it.
        let people = i["people"].as_array().unwrap();
        let id_of = |given: &Value| {
            let keys = [hex(&given["verifying_key"]), hex(&given["kem_public"])];
            let id = [&b"clatra/v1/member"[..], &keys.concat()].concat();
            array::<32>(&HEXLOWER.encode(&Sha256::digest(id)).into())
        };
        let ids = people.iter().map(id_of).collect();
        assert_eq!(in_order(ids, name), list(&e["people"]), "{name}");
        assert_eq!(body.people.len(), people.len(), "{name}");
        for (entry, id) in body.people.iter().zip(list(&e["people"])) {
            let given = people.iter().find(|given| id_of(given) == id).unwrap();
            assert_eq!(entry.keys.id(), id, "{name}");
            assert_eq!(entry.keys.signing.encode(), hex(&given["verifying_key"]));
            assert_eq!(entry.keys.kem.encode(), hex(&given["kem_public"]));
            assert_eq!(given["role"], entry.role, "{name}");
            assert_eq!(given["mark"], entry.mark, "{name}");
            let files = given["files"].as_array();
            let files = files.map(|_| in_order(list(&given["files"]), name));
            assert_eq!(entry.files, files, "{name}");
        }
        assert_eq!(body.known, in_order(list(&i["known"]), name), "{name}");
        assert_eq!(body.padding, i["padding"].as_bool(), "{name}");
        let older = i["older"].as_array().unwrap().iter();
        let older = older.map(|given| (array::<32>(&given["change"]), array(&given["root"])));
        let (hashes, roots): (Vec<[u8; 32]>, Vec<_>) =
            in_order(older.collect(), name).into_iter().unzip();
        assert_eq!(body.root.older, hashes, "{name}");

        roots_open(&v, &change, &roots);
    }
}

/// Every value between the random bytes and the wrappings, and the way back.
fn roots_open(v: &Value, change: &clatra_format_ref::change_set::Change, older: &[[u8; 32]]) {
    let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
    let vault_id = hex(&i["vault_id"]);
    let in_file = &change.body.root;
    let root = hex(&e["root"]);
    let randomness = hex(&i["randomness"]);
    assert_eq!(randomness[..32], root, "{name}");
    let of_root = |label| kdf(&vault_id, &root, label, b"");
    assert_eq!(of_root("clatra/v1/root-check"), hex(&e["check"]), "{name}");
    assert_eq!(in_file.check, array(&e["check"]), "{name}");
    let mut used = 32;
    if older.is_empty() {
        for field in ["older_roots", "sealed_aad", "sealed_plain", "sealed"] {
            assert!(e[field].is_null(), "{name}");
        }
    } else {
        assert_eq!(of_root("clatra/v1/older-roots"), hex(&e["older_roots"]));
        let aad = [
            b"clatra/v1/older-roots",
            &vault_id[..],
            &in_file.older.concat(),
        ];
        assert_eq!(hex(&e["sealed_aad"]), aad.concat(), "{name}");
        assert_eq!(hex(&e["sealed_plain"]), older.concat(), "{name}");
        let sealed = hex(&e["sealed"]);
        assert_eq!(in_file.sealed.as_ref(), Some(&sealed), "{name}");
        assert_eq!(sealed[..24], randomness[used..used + 24], "{name}");
        used += 24;
    }

    let to = i["to"].as_array().unwrap();
    let ids = in_order(list(&to.iter().map(|to| to["id"].clone()).collect()), name);
    let to: Vec<_> = (ids.iter())
        .map(|id| to.iter().find(|to| array(&to["id"]) == *id).unwrap())
        .collect();
    let wraps = e["wraps"].as_array().unwrap();
    assert_eq!((to.len(), wraps.len()), (in_file.wraps.len(), to.len()));
    for ((given, wrap), in_file) in to.iter().zip(wraps).zip(&in_file.wraps) {
        assert_eq!(given["id"], wrap["id"], "{name}");
        assert_eq!(in_file.id, array(&wrap["id"]), "{name}");
        let public_key = hex(&given["kem_public"]);
        let kem_ct = hex(&wrap["kem_ct"]);
        assert_eq!(in_file.kem_ct, kem_ct, "{name}");
        let made = xwing::encapsulate(&public_key, randomness[used..used + 64].try_into().unwrap());
        let made = made.unwrap();
        assert_eq!(made.kem_ct(), kem_ct, "{name}");
        assert_eq!(made.shared, array(&wrap["shared"]), "{name}");
        let context = [Sha256::digest(&kem_ct), Sha256::digest(&public_key)].concat();
        assert_eq!(context, hex(&wrap["context"]), "{name}");
        let kek = kdf(b"", &made.shared, "clatra/v1/slot-root", &context);
        assert_eq!(kek, hex(&wrap["kek"]), "{name}");
        let wrapped = hex(&wrap["wrapped_root"]);
        assert_eq!(in_file.wrapped_root, wrapped, "{name}");
        assert_eq!(wrapped[..24], randomness[used + 64..used + 88], "{name}");
        used += 88;

        // Everybody whose private keys are known opens it with them.
        if given.get("identity").is_none() {
            continue;
        }
        let me = identity(&given["identity"]);
        assert_eq!(me.id(), in_file.id, "{name}");
        let opened = change.open_root(&me).unwrap();
        assert_eq!(opened.expose()[..], root, "{name}");
        let check_of = |older_change: &[u8; 32]| {
            let mut hashes = change.body.root.older.iter();
            let at = hashes.position(|hash| hash == older_change)?;
            let check = kdf(&vault_id, &older[at], "clatra/v1/root-check", b"");
            Some(check.try_into().unwrap())
        };
        let roots = change.open_older_roots(&opened, check_of).unwrap();
        let roots: Vec<_> = roots
            .iter()
            .map(|older| match older {
                OlderRoot::Fits(root) => *root.expose(),
                _ => panic!("{name}"),
            })
            .collect();
        assert_eq!(roots, older, "{name}");
    }
    assert_eq!(used, randomness.len(), "{name}");
}

#[test]
fn ways_to_sign_in_are_read() {
    let (mut made, mut only_read) = (0, 0);
    for v in next("ways") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        if i.get("files").is_some() {
            continue;
        }
        let (bytes, vault_id) = (hex(&e["ways_file"]), array(&i["vault_id"]));
        let me = identity(&i["identity"]);
        let here = [PublicKeys::of(&me)];
        let file_name = stem(&e["file_name"], ".clw");
        assert_eq!(e["hash"], file_name, "{name}");
        let file = read_ways(&bytes, file_name, &vault_id, &here).unwrap();
        assert_eq!(file.encode(), bytes, "{name}");
        assert_eq!(file.hash(), array(&e["hash"]), "{name}");
        assert_eq!(file.member, array(&e["member_id"]), "{name}");
        assert_eq!(file.member, me.id(), "{name}");
        let expected = e["ways"].as_array().unwrap();
        assert_eq!(file.ways.len(), expected.len(), "{name}");
        for (way, expected) in file.ways.iter().zip(expected) {
            assert_eq!(way.fields, hex(&expected["fields"]), "{name}");
            assert_eq!(expected["tried"], file.is_tried(way), "{name}");
        }
        if i["only_read"] == true {
            only_read += 1;
            for (way, expected) in file.ways.iter().zip(expected) {
                assert_eq!(expected["kind"], way.kind, "{name}");
            }
            assert_eq!(e["replaces_count"], file.replaces.len(), "{name}");
            // Beside a way that is not tried, or that holds the identity of
            // somebody else, is one that opens.
            if let Some(key) = i.get("recovery_key") {
                let opens: Vec<_> = expected.iter().map(|way| way["opens"] == true).collect();
                assert_eq!(opens, [false, true], "{name}");
                for (way, opens) in file.ways.iter().zip(opens) {
                    let opened = file.is_tried(way).then(|| {
                        let opened = open_recovery_way(way, &file.member, &secret(key));
                        opened.map(|identity| *identity.seed().expose())
                    });
                    match opened {
                        Some(Ok(seed)) => assert!(opens && &seed == me.seed().expose(), "{name}"),
                        Some(Err(e)) => {
                            assert_eq!((opens, e), (false, FormatError::AuthFailed), "{name}");
                        }
                        None => assert!(!opens, "{name}"),
                    }
                }
            }
            continue;
        }
        made += 1;
        assert_eq!(
            file.replaces,
            in_order(list(&i["replaces"]), name),
            "{name}"
        );
        // The one who signs writes the same bytes.
        let again = WaysFile::new(&me, &vault_id, file.replaces.clone(), file.ways.clone());
        assert_eq!(again.as_ref(), Ok(&file), "{name}");
        let message = hex(&e["message"]);
        let fields = message.strip_prefix(b"clatra/v1/sign-ways").unwrap();
        assert_eq!(fields[0], 0x85, "{name}");
        assert_eq!(fields[1..], bytes[1..fields.len()], "{name}");
        assert_eq!(bytes.len(), fields.len() + 3 + 3373, "{name}");

        let randomness = hex(&i["randomness"]);
        let mut nonces = randomness.chunks(24);
        let given = i["ways"].as_array().unwrap();
        for ((way, given), expected) in file.ways.iter().zip(given).zip(expected) {
            assert_eq!(given["kind"], way.kind, "{name}");
            opens_way(way, given, expected, &me, &mut nonces);
        }
        assert_eq!(nonces.next(), None, "{name}");
    }
    assert_eq!((made, only_read), (12, 21));
}

fn opens_way<'a>(
    way: &Way,
    given: &Value,
    expected: &Value,
    me: &Identity,
    nonces: &mut impl Iterator<Item = &'a [u8]>,
) {
    let key_file = given.get("key_file").map(hex);
    let (label, opened, wrapped) = match way.read_fields().unwrap() {
        WayFields::Password {
            wrapped_identity,
            params,
        } => {
            let argon2 = &given["argon2"];
            assert_eq!(argon2["m_kib"], params.m_kib);
            assert_eq!(argon2["t"], params.t);
            assert_eq!(argon2["p"], params.p);
            assert_eq!(params.salt, array(&argon2["salt"]));
            let typed = text(&given["password_utf8"]);
            let normalized = text(&expected["password_nfc_utf8"]);
            let changes = typed != normalized;
            assert_eq!(changes, typed.ends_with('\u{301}'), "{typed}");
            let mut ikm = hex(&expected["argon2id"]);
            if let Some(key_file) = &key_file {
                let hash = Sha256::digest(key_file);
                assert_eq!(*hash, array::<32>(&expected["key_file_hash"]));
                ikm.extend(hash);
            }
            assert_eq!(ikm, hex(&expected["ikm"]));
            let opened = open_password_way(way, &me.id(), &normalized, key_file.as_deref());
            ("clatra/v1/slot-password", opened, wrapped_identity)
        }
        WayFields::RecoveryKey { wrapped_identity } => {
            let key: Secret<32> = secret(&given["recovery_key"]);
            assert_eq!(given["recovery_key"], expected["ikm"]);
            let text = expected["recovery_key_text"].as_str().unwrap();
            assert_eq!(*recovery_key_text(&key), text);
            assert_eq!(parse_recovery_key(text).unwrap().expose(), key.expose());
            let opened = open_recovery_way(way, &me.id(), &key);
            ("clatra/v1/slot-recovery", opened, wrapped_identity)
        }
        WayFields::KeyFile { wrapped_identity } => {
            let opened = open_key_file_way(way, &me.id(), key_file.as_ref().unwrap());
            assert_eq!(expected["ikm"], expected["key_file_hash"]);
            ("clatra/v1/slot-keyfile", opened, wrapped_identity)
        }
        WayFields::Unknown => {
            assert_eq!(given["fields"], expected["fields"]);
            return;
        }
    };
    assert_eq!(opened.unwrap().seed().expose(), me.seed().expose());
    assert_eq!(wrapped, hex(&expected["wrapped_identity"]));
    assert_eq!(&wrapped[..24], nonces.next().unwrap());
    let kek = kdf(b"", &hex(&expected["ikm"]), label, b"");
    assert_eq!(kek, hex(&expected["kek"]));
}

#[test]
fn ways_in_use() {
    let sets: Vec<_> = next("ways")
        .into_iter()
        .filter(|v| v["inputs"].get("files").is_some())
        .collect();
    assert_eq!(sets.len(), 6);
    for v in sets {
        let (i, name) = (&v["inputs"], &v["name"]);
        let here: Vec<_> = (i["identities"].as_array().unwrap().iter())
            .map(|seed| PublicKeys::of(&identity(seed)))
            .collect();
        let read = |given: &Value| {
            let file_name = stem(&given["file_name"], ".clw");
            let bytes = hex(&given["ways_file"]);
            read_ways(&bytes, file_name, &array(&i["vault_id"]), &here).ok()
        };
        let given = i["files"].as_array().unwrap();
        let mut files: Vec<_> = given.iter().filter_map(read).collect();
        let forged = usize::from(name == "in-use-forged-file-replaces-nothing");
        assert_eq!(files.len(), given.len() - forged, "{name}");
        // The order in which they are found does not matter.
        for _ in 0..2 {
            files.reverse();
            let in_use = files_in_use(&files, &array(&i["member_id"]));
            let mut hashes: Vec<_> = in_use.iter().map(|file| file.hash()).collect();
            hashes.sort();
            assert_eq!(hashes, list(&v["expected"]["in_use"]), "{name}");
        }
    }
}

#[test]
fn invitation_requests_are_read() {
    for v in next("request") {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let (bytes, vault_id) = (hex(&e["request"]), array(&i["vault_id"]));
        let file_name = stem(&e["file_name"], ".clq");
        let request = read_invitation_request(&bytes, file_name, &vault_id).unwrap();
        assert_eq!(request.encode(), bytes, "{name}");
        assert_eq!(request.keys.id(), array(&e["member_id"]), "{name}");
        assert_eq!(e["member_id"].as_str().unwrap()[..32], *file_name);
        assert_eq!(i["created_ms"], request.created_ms, "{name}");
        let asked = i["name_utf8"].as_str().map(|_| text(&i["name_utf8"]));
        assert_eq!(request.name, asked, "{name}");
        let ways = i["ways_file"].as_str().map(|_| hex(&i["ways_file"]));
        assert_eq!(request.ways, ways, "{name}");
        let message = hex(&e["message"]);
        let fields = message.strip_prefix(b"clatra/v1/sign-request").unwrap();
        assert_eq!(fields[0], 0x87, "{name}");
        assert_eq!(fields[1..], bytes[1..fields.len()], "{name}");
        let print = request.fingerprint();
        assert_eq!(e["fingerprint"], fingerprint_groups(&print), "{name}");
        assert_eq!(e["words"], fingerprint_words(&print), "{name}");
        assert_eq!(e["link"], fingerprint_link(&print), "{name}");

        // The one who asks writes the same bytes.
        let made = InvitationRequest::new(
            &identity(&i["identity"]),
            &vault_id,
            request.created_ms,
            asked.as_deref(),
            ways.as_deref(),
        );
        assert_eq!(made, Ok(request), "{name}");
    }
}

#[test]
fn what_is_invalid_in_the_next_form_is_refused() {
    for v in next("invalid") {
        let (i, name) = (&v["inputs"], &v["name"]);
        let vault_id = array(&i["vault_id"]);
        let here = known_keys(&i["signer_identity"]);
        let read = || {
            let file = match i["zeros"].as_u64() {
                Some(len) => vec![0; len as usize],
                None => hex(&i["change"]),
            };
            read_change(&file, stem(&i["file_name"], ".clc"), &vault_id, &here)
        };
        let result = match i["operation"].as_str().unwrap() {
            "decode_change" => read().map(drop),
            "open_change" => {
                // It is in order, and only the one who opens it sees more.
                opens_as_expected(&v, &read().unwrap());
                continue;
            }
            "decode_ways" => {
                let file_name = stem(&i["file_name"], ".clw");
                read_ways(&hex(&i["ways_file"]), file_name, &vault_id, &here).map(drop)
            }
            "decode_request" => {
                let file_name = stem(&i["file_name"], ".clq");
                read_invitation_request(&hex(&i["request"]), file_name, &vault_id).map(drop)
            }
            other => panic!("unknown operation {other}"),
        };
        let error = format!("{:?}", result.expect_err("must be refused"));
        assert_eq!(v["expected"]["error"], error, "{name}");
    }
}

fn opens_as_expected(v: &Value, change: &clatra_format_ref::change_set::Change) {
    let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
    let given = i["older"].as_array().unwrap();
    let hashes: Vec<_> = given.iter().map(|g| array(&g["change"])).collect();
    assert_eq!(change.body.root.older, hashes, "{name}");
    let root = match change.open_root(&identity(&i["identity"])) {
        Ok(root) => root,
        Err(error) => {
            assert_eq!(e["root"], format!("{error:?}"), "{name}");
            assert!(e["older"].is_null(), "{name}");
            return;
        }
    };
    assert_eq!(root.expose(), &array(&e["root"]), "{name}");
    let check_of = |change: &[u8; 32]| {
        let given = given.iter().find(|g| array(&g["change"]) == *change)?;
        given["check"].as_str().map(|_| array(&given["check"]))
    };
    let expected = e["older"].as_array().unwrap();
    match change.open_older_roots(&root, check_of) {
        Err(error) => {
            assert_eq!(expected.len(), hashes.len(), "{name}");
            let error = format!("{error:?}");
            assert!(expected.iter().all(|e| *e == *error), "{name}");
        }
        Ok(older) => {
            assert_eq!(expected.len(), older.len(), "{name}");
            for (older, expected) in older.iter().zip(expected) {
                match older {
                    OlderRoot::Fits(root) => assert_eq!(root.expose(), &array(expected)),
                    OlderRoot::DoesNotFit => assert_eq!(expected, "AuthFailed", "{name}"),
                    OlderRoot::Unchecked => assert_eq!(expected, "unchecked", "{name}"),
                }
            }
        }
    }
}

/// What must not get lost when the vectors are made in another way.
#[test]
fn every_kind_of_case_is_there() {
    let names = |module: &str| -> Vec<String> {
        let name = |v: Value| v["name"].as_str().unwrap().to_string();
        next(module).into_iter().map(name).collect()
    };
    let there = |module: &str, prefix: &str, cases: &[&str]| {
        let names = names(module);
        for case in cases {
            let name = format!("{prefix}{case}");
            assert!(names.contains(&name), "{name} is missing");
        }
    };
    let changes = [
        "first-with-padding",
        "first-without-padding",
        "adding",
        "removing-with-0-files",
        "removing-with-1-file",
        "removing-with-3-files",
        "lowering-an-admin",
        "without-people-three-older-roots",
        "root-only-known",
        "owner-entry-in-a-later-change",
        "mark-1-twice-without-an-entry-of-the-owner",
        "24-people",
        "inputs-not-in-order",
    ];
    there("config", "", &changes);
    let ways = [
        "password",
        "password-with-key-file",
        "recovery-key-of-the-owner",
        "key-file",
        "kind-9-with-1024-bytes",
        "largest",
        "in-use-none-replaces-the-other",
        "in-use-one-replaces-both",
        "in-use-file-between-is-gone",
        "password-that-nfkc-changes",
        "password-with-parallelism-4",
        "password-and-key-file-of-the-owner-are-not-tried",
        "replacing-a-file-and-what-it-replaced",
        "inputs-not-in-order",
        "not-tried-password-65535-kib",
        "not-tried-password-4194305-kib",
        "not-tried-password-2-passes",
        "not-tried-password-65-passes",
        "not-tried-password-parallelism-0",
        "not-tried-password-parallelism-17",
        "not-tried-recovery-key-empty",
        "not-tried-key-file-extra-field",
        "recovery-key-opens-another-identity",
    ];
    there("ways", "", &ways);
    there("request", "", &["with-ways", "without-ways", "largest"]);

    let conditions = [
        // 1
        "role-4-for-somebody-else",
        "owner-with-role-3",
        "owner-without-padding",
        "padding-without-the-owner",
        "owner-without-mark-1",
        "owner-with-mark-1-twice",
        // 2
        "role-3-by-an-admin",
        "role-4-by-an-admin",
        "mark-1-by-an-admin",
        // 3
        "mark-1-with-role-0",
        "mark-1-with-role-1",
        "mark-1-with-role-4",
        // 4
        "no-files-with-role-0",
        "no-files-with-role-1",
        "files-with-role-2",
        "files-with-role-3",
        "files-with-role-4",
        // 5
        "known-and-older",
        // 6
        "ed25519-key-of-order-8",
        "ed25519-key-in-another-encoding",
        "ed25519-key-that-is-no-point",
        "ml-kem-coefficient-is-the-modulus",
    ];
    there("invalid", "decode-change-", &conditions);
    let forms = [
        "known-not-in-order",
        "known-one-twice",
        "known-of-33-bytes",
        "older-not-in-order",
        "older-one-twice",
        "files-not-in-order",
        "files-one-twice",
        "files-of-33-bytes",
        "people-not-in-order",
        "people-one-twice",
        "wraps-not-in-order",
        "wraps-one-person-twice",
        "no-wrapping",
        "sealed-one-byte-short",
        "kem-ct-of-1119-bytes",
        "wrapped-root-of-71-bytes",
        "of-another-storage",
        "version-changed-after-signing",
        "vault-id-changed-after-signing",
        "signer-changed-after-signing",
        "body-changed-after-signing",
        "ml-dsa-half-of-signature-changed",
        "ed25519-half-of-signature-changed",
        "version-2",
        "version-2-of-another-storage",
        "version-2-nothing-gives-keys",
        "owner-with-role-0-in-a-later-change",
        "owner-with-role-3-in-a-later-change",
        "padding-undefined",
        "64-mib-and-1-byte",
    ];
    there("invalid", "decode-change-", &forms);
    let ways = [
        "0-ways",
        "17-ways",
        "fields-of-1025-bytes",
        "kind-0",
        "version-0",
        "version-2-with-one-field-more",
        "version-2-with-a-field-of-another-type",
        "signed-by-another",
        "65537-bytes",
    ];
    there("invalid", "decode-ways-", &ways);
    let requests = [
        "ways-of-another-person",
        "ways-that-name-another-person",
        "ways-for-another-storage",
        "32769-bytes",
        "version-0",
        "version-2-with-one-field-more",
        "version-2-with-a-field-of-another-type",
        "name-undefined",
        "name-is-not-utf-8",
        "name-of-33-characters-in-66-bytes",
    ];
    there("invalid", "decode-request-", &requests);
    let opening = [
        "older-roots-exchanged",
        "older-root-is-another",
        "older-change-is-not-here",
    ];
    there("invalid", "open-change-", &opening);
}
