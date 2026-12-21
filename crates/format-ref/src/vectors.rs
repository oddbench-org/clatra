//! Test vector generator. The output depends only on this file and the format:
//! randomness is replaced by bytes recorded in `inputs.randomness`, in the
//! order in which the operation consumes them.

use std::collections::BTreeMap;

use data_encoding::HEXLOWER;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    aead,
    blocks::{BLOCK_SIZE, seal_block_with},
    cbor,
    config::{Config, Member, create_vault_with, encode_slot, rotate_with, verify_successor},
    entry::{EntryFile, EntryKind, EntryMeta, meta_aad, open_entry, padded_len, seal_meta_with},
    fingerprint::{fingerprint_bytes, fingerprint_link, fingerprint_words},
    header::{FileHeader, leaf_hash, merkle_root, sign_header, wrap_file_key_with},
    keys::{derive_epoch_keys, wrap_key_with},
    names::{SHORTEN_THRESHOLD, encrypt_name, shorten},
    request::{MAX_REQUEST_LEN, Request, open_request},
    slots::{
        Argon2Params, Identity, Slot, SlotPayload, fingerprint, seal_keyfile_slot_with,
        seal_password_slot_with, seal_recipient_slot_with, seal_recovery_slot_with,
    },
    types::{Secret, Suite},
};

const SUITES: [(Suite, &str); 2] = [
    (Suite::Aes256Gcm, "suite1"),
    (Suite::XChaCha20Poly1305, "suite2"),
];

/// Reproducible byte stream that remembers what it handed out.
struct Recorder {
    seed: String,
    bytes: Vec<u8>,
}

impl Recorder {
    fn new(seed: &str) -> Recorder {
        Recorder {
            seed: format!("clatra test vector: {seed}"),
            bytes: Vec::new(),
        }
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            let n = self.bytes.len() as u64;
            *b = Sha256::new()
                .chain_update(&self.seed)
                .chain_update(n.to_be_bytes())
                .finalize()[0];
            self.bytes.push(*b);
        }
    }
}

fn hex(b: &[u8]) -> String {
    HEXLOWER.encode(b)
}

/// Fixed secret or identifier derived from its purpose.
fn fixed<const N: usize>(purpose: &str) -> [u8; N] {
    let mut out = [0; N];
    Recorder::new(purpose).fill(&mut out);
    out
}

fn vector(name: impl Into<String>, inputs: Value, expected: Value) -> Value {
    json!({ "name": name.into(), "inputs": inputs, "expected": expected })
}

/// File name → contents.
pub fn generate() -> BTreeMap<&'static str, String> {
    let files = [
        ("keys.json", keys()),
        ("names.json", names()),
        ("blocks.json", blocks()),
        ("header.json", headers()),
        ("slots.json", slots()),
        ("config.json", configs()),
        ("request.json", requests()),
        ("invalid.json", invalid()),
    ];
    files
        .into_iter()
        .map(|(file, vectors)| {
            let text = serde_json::to_string_pretty(&vectors).expect("plain JSON values");
            (file, text + "\n")
        })
        .collect()
}

fn keys() -> Vec<Value> {
    let (root, vault_id) = (fixed::<32>("root"), fixed::<16>("vault id"));
    let mut out = Vec::new();
    for epoch in [0, 1, u32::MAX] {
        let k = derive_epoch_keys(&Secret::from_bytes(root), &vault_id, epoch);
        out.push(vector(
            format!("epoch-keys-{epoch}"),
            json!({ "root": hex(&root), "vault_id": hex(&vault_id), "epoch": epoch }),
            json!({
                "file_wrap": hex(k.file_wrap.expose()),
                "config_mac": hex(k.config_mac.expose()),
                "epoch_chain": hex(k.epoch_chain.expose()),
            }),
        ));
    }
    for (suite, label) in SUITES {
        let mut rng = Recorder::new(label);
        let (kek, key) = (fixed::<32>("kek"), fixed::<32>("wrapped key"));
        let wrapped = wrap_key_with(
            &Secret::from_bytes(kek),
            suite,
            b"associated data",
            &key,
            &mut |b| rng.fill(b),
        );
        out.push(vector(
            format!("wrap-{label}"),
            json!({
                "suite": suite.id(), "kek": hex(&kek), "key": hex(&key),
                "aad": hex(b"associated data"), "randomness": hex(&rng.bytes),
            }),
            json!({ "wrapped": hex(&wrapped) }),
        ));
    }
    out
}

fn names() -> Vec<Value> {
    let (name_key, dir) = (fixed::<64>("name key"), fixed::<16>("directory"));
    let long = "long name ".repeat(12);
    [
        ("ascii", "report.txt"),
        ("decomposed", "e\u{301}.txt"),
        ("composed", "\u{e9}.txt"),
        ("cyrillic", "Отчёт.pdf"),
        ("shortened", &long),
    ]
    .into_iter()
    .map(|(label, name)| {
        let key = Secret::from_bytes(name_key);
        let encrypted = encrypt_name(&key, &dir, name).expect("valid name");
        let normalized = crate::names::decrypt_name(&key, &dir, &encrypted).expect("own output");
        vector(
            label,
            json!({
                "name_key": hex(&name_key), "parent_dir_id": hex(&dir),
                "name_utf8": hex(name.as_bytes()),
                "threshold": SHORTEN_THRESHOLD,
            }),
            json!({
                "normalized": normalized, "shortened": shorten(&encrypted, SHORTEN_THRESHOLD),
                "encrypted": encrypted,
            }),
        )
    })
    .collect()
}

fn blocks() -> Vec<Value> {
    let (key, file_id) = (fixed::<32>("file key"), fixed::<16>("file id"));
    let mut out = Vec::new();
    for (suite, label) in SUITES {
        for (index, plaintext) in [(0, &b""[..]), (1, b"a"), (1 << 40, b"block contents")] {
            let mut rng = Recorder::new(&format!("block {label} {index}"));
            let sealed = seal_block_with(
                suite,
                &Secret::from_bytes(key),
                &file_id,
                index,
                plaintext,
                &mut |b| rng.fill(b),
            );
            out.push(vector(
                format!("{label}-index-{index}"),
                json!({
                    "suite": suite.id(), "file_key": hex(&key), "file_id": hex(&file_id),
                    "index": index, "plaintext": hex(plaintext),
                    "randomness": hex(&rng.bytes),
                }),
                json!({ "sealed": hex(&sealed), "leaf_hash": hex(&leaf_hash(&sealed)) }),
            ));
        }
    }
    out
}

fn headers() -> Vec<Value> {
    let mut out = Vec::new();
    for count in [0u8, 1, 2, 3, 5] {
        let leaves: Vec<[u8; 32]> = (0..count).map(|i| leaf_hash(&[i])).collect();
        out.push(vector(
            format!("merkle-root-{count}"),
            json!({ "leaves": leaves.iter().map(|l| hex(l)).collect::<Vec<_>>() }),
            json!({ "merkle_root": hex(&merkle_root(&leaves)) }),
        ));
    }
    let identity = fixed::<96>("identity");
    let signing = Identity::from_seed(&Secret::from_bytes(identity)).signing;
    let (root, vault_id) = (fixed::<32>("root"), fixed::<16>("vault id"));
    let (file_key, file_id) = (fixed::<32>("file key"), fixed::<16>("file id"));
    let long_name = encrypt_name(
        &Secret::from_bytes(fixed("name key")),
        &fixed("directory"),
        &"long name ".repeat(12),
    )
    .expect("valid name");
    let short_name = encrypt_name(
        &Secret::from_bytes(fixed("name key")),
        &fixed("directory"),
        "short",
    )
    .expect("valid name");
    let metas = [
        EntryMeta::File {
            size: BLOCK_SIZE as u64 + 1,
            mtime_ms: 1_700_000_000_000,
        },
        EntryMeta::Directory {
            dir_id: fixed("child directory"),
            mtime_ms: -1,
        },
        EntryMeta::Symlink {
            target: "../цель".into(),
            mtime_ms: 0,
        },
    ];
    for (suite, label) in SUITES {
        for meta in &metas {
            let kind = meta.kind();
            let name = match kind {
                EntryKind::Directory => &short_name,
                _ => &long_name,
            };
            let mut rng = Recorder::new(&format!("header {label} {kind:?}"));
            let keys = derive_epoch_keys(&Secret::from_bytes(root), &vault_id, 1);
            let key = Secret::from_bytes(file_key);
            let wrapped = wrap_file_key_with(&keys, suite, &file_id, &key, &mut |b| rng.fill(b));
            let meta_enc = seal_meta_with(suite, &key, &file_id, meta, &mut |b| rng.fill(b))
                .expect("valid metadata");
            let (meta_json, plain_len, leaves) = match meta {
                EntryMeta::File { size, mtime_ms } => (
                    json!({ "size": size, "mtime_ms": mtime_ms }),
                    *size,
                    vec![leaf_hash(b"0"), leaf_hash(b"1")],
                ),
                EntryMeta::Directory { dir_id, mtime_ms } => (
                    json!({ "dir_id": hex(dir_id), "mtime_ms": mtime_ms }),
                    0,
                    vec![],
                ),
                EntryMeta::Symlink { target, mtime_ms } => (
                    json!({ "target_utf8": hex(target.as_bytes()), "mtime_ms": mtime_ms }),
                    0,
                    vec![],
                ),
            };
            let h = FileHeader {
                suite,
                kind,
                epoch: 1,
                file_id,
                parent_dir_id: fixed("directory"),
                enc_name_hash: Sha256::digest(name).into(),
                version: 7,
                plain_len,
                key_writes: 3,
                meta_enc,
                wrapped_file_key: wrapped,
                merkle_root: merkle_root(&leaves),
                signer: Identity::from_seed(&Secret::from_bytes(identity)).id(),
            };
            let entry = EntryFile {
                signature: sign_header(&h, &vault_id, &signing),
                header: h.clone(),
                long_name: shorten(name, SHORTEN_THRESHOLD).map(|_| name.clone()),
                leaves: leaves.clone(),
            };
            out.push(vector(
                format!("entry-{kind:?}-{label}").to_lowercase(),
                json!({
                    "suite": suite.id(), "kind": kind as u8, "root": hex(&root),
                    "vault_id": hex(&vault_id), "epoch": h.epoch, "file_key": hex(&file_key),
                    "file_id": hex(&file_id), "parent_dir_id": hex(&h.parent_dir_id),
                    "encrypted_name": name, "threshold": SHORTEN_THRESHOLD, "version": h.version,
                    "plain_len": h.plain_len, "key_writes": h.key_writes, "meta": meta_json,
                    "leaves": leaves.iter().map(|l| hex(l)).collect::<Vec<_>>(),
                    "signer_identity": hex(&identity), "randomness": hex(&rng.bytes),
                }),
                json!({
                    "header": hex(&h.encode()), "signer": hex(&h.signer),
                    "verifying_key": hex(&signing.verifying_key().encode()),
                    "signature": hex(&entry.signature), "file": hex(&entry.encode()),
                }),
            ));
        }
    }
    for len in [
        0,
        1,
        2,
        9,
        100,
        BLOCK_SIZE as u64 + 1,
        1 << 40,
        (1 << 40) + 1,
    ] {
        out.push(vector(
            format!("padded-length-{len}"),
            json!({ "length": len }),
            json!({ "padded": padded_len(len) }),
        ));
    }
    out
}

fn payload() -> ([u8; 32], [u8; 96], SlotPayload) {
    let (root, identity) = (fixed::<32>("root"), fixed::<96>("identity"));
    let payload = SlotPayload {
        root: Secret::from_bytes(root),
        identity: Identity::from_seed(&Secret::from_bytes(identity)),
    };
    (root, identity, payload)
}

fn slots() -> Vec<Value> {
    let (root, identity, payload) = payload();
    let kem = payload.identity.kem.public_key();
    let params = Argon2Params {
        m_kib: Argon2Params::MIN_M_KIB,
        t: Argon2Params::MIN_T,
        p: 4,
        salt: fixed("salt"),
    };
    let recovery = fixed::<32>("recovery key");
    let keyfile = &b"key file contents"[..];
    let password = "пароль é";
    let mut out = Vec::new();
    for (suite, label) in SUITES {
        for kind in [
            "password",
            "password-keyfile",
            "recovery",
            "keyfile",
            "recipient",
        ] {
            let mut rng = Recorder::new(&format!("slot {label} {kind}"));
            let mut fill = |b: &mut [u8]| rng.fill(b);
            let mut inputs = json!({
                "suite": suite.id(), "root": hex(&root), "identity": hex(&identity),
            });
            let mut password_slot = |keyfile: Option<&[u8]>| -> Slot {
                inputs["password_utf8"] = hex(password.as_bytes()).into();
                inputs["argon2"] = json!({
                    "m_kib": params.m_kib, "t": params.t, "p": params.p,
                    "salt": hex(&params.salt),
                });
                if let Some(keyfile) = keyfile {
                    inputs["keyfile"] = hex(keyfile).into();
                }
                let params = params.clone();
                seal_password_slot_with(suite, password, keyfile, params, &payload, &mut fill)
                    .expect("valid parameters")
            };
            let slot = match kind {
                "password" => password_slot(None),
                "password-keyfile" => password_slot(Some(keyfile)),
                "recovery" => {
                    inputs["recovery_key"] = hex(&recovery).into();
                    let key = Secret::from_bytes(recovery);
                    seal_recovery_slot_with(suite, &key, &payload, &mut fill)
                }
                "keyfile" => {
                    inputs["keyfile"] = hex(keyfile).into();
                    seal_keyfile_slot_with(suite, keyfile, &payload, &mut fill)
                }
                _ => seal_recipient_slot_with(suite, &kem, &payload.root, &mut fill),
            };
            inputs["randomness"] = hex(&rng.bytes).into();
            let fields = encode_slot(&slot).into_array().expect("slots are arrays");
            let slot = hex(&cbor::encode(fields));
            out.push(vector(
                format!("{kind}-{label}"),
                inputs,
                json!({ "slot": slot }),
            ));
        }
    }
    let vk = payload.identity.signing.verifying_key();
    out.push(vector(
        "fingerprint",
        json!({ "identity": hex(&identity) }),
        json!({
            "kem_public": hex(&kem.encode()), "verifying_key": hex(&vk.encode()),
            "fingerprint": fingerprint(&kem, &vk),
            "words": fingerprint_words(&fingerprint_bytes(&kem, &vk)),
            "link": fingerprint_link(&fingerprint_bytes(&kem, &vk)),
        }),
    ));
    out
}

/// The identity that asks, and the storage it asks.
fn asking() -> ([u8; 96], [u8; 16]) {
    (fixed("identity that asks"), fixed("storage that is asked"))
}

fn requests() -> Vec<Value> {
    let (seed, vault_id) = asking();
    let identity = Identity::from_seed(&Secret::from_bytes(seed));
    // The longest name: 64 bytes.
    let long = "щ".repeat(32);
    let cases = [
        ("no-name", None, 0),
        ("name", Some("Anna"), 1_800_000_000_000),
        ("longest-name", Some(&*long), u64::MAX),
    ];
    let mut out = Vec::new();
    for (label, name, created_ms) in cases {
        let request = Request::new(vault_id, &identity, created_ms, name).expect("a valid name");
        let mut inputs = json!({
            "identity": hex(&seed), "vault_id": hex(&vault_id), "created_ms": created_ms,
        });
        if let Some(name) = name {
            inputs["name_utf8"] = hex(name.as_bytes()).into();
        }
        let fingerprint = request.fingerprint();
        out.push(vector(
            label,
            inputs,
            json!({
                "request": hex(&request.encode()),
                "member_id": hex(&request.member_id()),
                "file_name": format!("{}.clq", request.stem()),
                "words": fingerprint_words(&fingerprint),
                "link": fingerprint_link(&fingerprint),
            }),
        ));
    }
    out
}

/// Files that are not a request, or not one for this storage and this name.
fn invalid_requests() -> Vec<Value> {
    let (seed, vault_id) = asking();
    let identity = Identity::from_seed(&Secret::from_bytes(seed));
    let other = Identity::from_seed(&Secret::from_bytes(fixed("another identity that asks")));
    let request = Request::new(vault_id, &identity, 5, Some("Anna")).expect("a valid name");
    let by_other = Request::new(vault_id, &other, 5, Some("Anna")).expect("a valid name");
    let canonical = request.encode();
    let stem = request.stem();

    // The fields of the array, to build what the encoder refuses to.
    let fields = |r: &Request| {
        let value: ciborium::Value =
            ciborium::from_reader(&r.encode()[..]).expect("it was just encoded");
        value.into_array().expect("requests are arrays")
    };
    let with = |at: usize, value: ciborium::Value| {
        let mut all = fields(&request);
        all[at] = value;
        cbor::encode(all)
    };
    let signed_name = |name: &str| {
        // Signed by the right key, so only the name is wrong.
        let mut all = fields(&request);
        all[5] = ciborium::Value::Text(name.into());
        let message = cbor::encode(all[..6].to_vec());
        let signature = identity.signing.sign("clatra/v1/sign-request", &message);
        all[6] = ciborium::Value::Bytes(signature);
        cbor::encode(all)
    };
    let mut trailing = canonical.clone();
    trailing.push(0);
    let mut too_long = canonical.clone();
    too_long.resize(MAX_REQUEST_LEN + 1, 0);
    let mut flipped = request.clone();
    *flipped.signature.last_mut().expect("a signature") ^= 1;
    let mut short = fields(&request);
    short.remove(5);
    let mut long = fields(&request);
    long.push(ciborium::Value::Null);
    let relabelled = {
        let message = cbor::encode(fields(&request)[..6].to_vec());
        let signature = identity.signing.sign("clatra/v1/sign-config", &message);
        with(6, ciborium::Value::Bytes(signature))
    };
    let changed = |change: &dyn Fn(&mut Request)| {
        let mut changed = request.clone();
        change(&mut changed);
        changed.encode()
    };
    let other_vault: [u8; 16] = fixed("another storage");
    let upper = stem.to_uppercase();
    let other_stem = by_other.stem();
    // Under the name its keys give, so that only the signature is wrong.
    let mut mixed = request.clone();
    mixed.kem_public = by_other.kem_public.clone();
    let mixed_stem = mixed.stem();
    let whole_id = hex(&request.member_id());
    let files: Vec<(&str, Vec<u8>, [u8; 16], &str)> = vec![
        (
            "truncated",
            canonical[..canonical.len() - 1].to_vec(),
            vault_id,
            &stem,
        ),
        ("trailing-byte", trailing, vault_id, &stem),
        // The version number in two bytes instead of one.
        (
            "long-integer",
            [&canonical[..1], &[0x18, 0x01], &canonical[2..]].concat(),
            vault_id,
            &stem,
        ),
        ("too-long", too_long, vault_id, &stem),
        ("not-an-array", vec![0xa0], vault_id, &stem),
        ("unknown-version", with(0, 2.into()), vault_id, &stem),
        ("missing-field", cbor::encode(short), vault_id, &stem),
        ("extra-field", cbor::encode(long), vault_id, &stem),
        (
            "short-vault-id",
            with(1, ciborium::Value::Bytes(vec![0; 15])),
            vault_id,
            &stem,
        ),
        (
            "short-signing-key",
            with(2, ciborium::Value::Bytes(vec![0; 1983])),
            vault_id,
            &stem,
        ),
        (
            "short-kem-key",
            with(3, ciborium::Value::Bytes(vec![0; 1215])),
            vault_id,
            &stem,
        ),
        ("negative-time", with(4, (-1).into()), vault_id, &stem),
        (
            "name-as-bytes",
            with(5, ciborium::Value::Bytes(b"Anna".to_vec())),
            vault_id,
            &stem,
        ),
        ("empty-name", signed_name(""), vault_id, &stem),
        (
            "name-of-65-bytes",
            signed_name(&"a".repeat(65)),
            vault_id,
            &stem,
        ),
        (
            "short-signature",
            with(6, ciborium::Value::Bytes(vec![0; 3372])),
            vault_id,
            &stem,
        ),
        ("flipped-signature", flipped.encode(), vault_id, &stem),
        (
            "changed-name",
            changed(&|r| r.name = Some("Anne".into())),
            vault_id,
            &stem,
        ),
        ("removed-name", changed(&|r| r.name = None), vault_id, &stem),
        (
            "changed-time",
            changed(&|r| r.created_ms = 6),
            vault_id,
            &stem,
        ),
        (
            "changed-vault",
            changed(&|r| r.vault_id = other_vault),
            other_vault,
            &stem,
        ),
        // The keys of one with the proof of another.
        (
            "signature-of-another",
            changed(&|r| r.signature = by_other.signature.clone()),
            vault_id,
            &stem,
        ),
        ("kem-key-of-another", mixed.encode(), vault_id, &mixed_stem),
        ("signed-as-a-configuration", relabelled, vault_id, &stem),
        // Well-formed, but not for this place.
        ("of-another-storage", canonical.clone(), other_vault, &stem),
        ("name-of-another", canonical.clone(), vault_id, &other_stem),
        ("name-in-upper-case", canonical.clone(), vault_id, &upper),
        (
            "name-with-the-whole-id",
            canonical.clone(),
            vault_id,
            &whole_id,
        ),
    ];
    let mut out = Vec::new();
    for (name, bytes, vault_id, stem) in files {
        let error = open_request(&bytes, &vault_id, stem).expect_err(name);
        out.push(vector(
            format!("decode-request-{name}"),
            json!({
                "operation": "decode_request", "request": hex(&bytes),
                "vault_id": hex(&vault_id), "file_name": format!("{stem}.clq"),
            }),
            json!({ "error": format!("{error:?}") }),
        ));
    }
    out
}

fn configs() -> Vec<Value> {
    let mut out = Vec::new();
    for (suite, label) in SUITES {
        let (root, identity, payload) = payload();
        let member = |rng: &mut Recorder| {
            let kem_public = payload.identity.kem.public_key();
            let root = &payload.root;
            Member {
                verifying_key: payload.identity.signing.verifying_key(),
                slots: vec![seal_recipient_slot_with(
                    suite,
                    &kem_public,
                    root,
                    &mut |b| rng.fill(b),
                )],
                kem_public,
            }
        };
        let mut rng = Recorder::new(&format!("create {label}"));
        let first = member(&mut rng);
        let created = create_vault_with(suite, first, &payload, &mut |b| rng.fill(b));
        out.push(vector(
            format!("create-{label}"),
            json!({
                "suite": suite.id(), "root": hex(&root), "signer_identity": hex(&identity),
                "randomness": hex(&rng.bytes),
            }),
            json!({
                "config": hex(&created.encode()), "hash": hex(&created.hash()),
                "root": hex(&root),
            }),
        ));

        let mut rng = Recorder::new(&format!("rotate {label}"));
        let (rotated, new_root) = rotate_with(&created, &payload, &[], &mut |b| rng.fill(b))
            .expect("the signer is a member");
        out.push(vector(
            format!("rotate-{label}"),
            json!({
                "suite": suite.id(), "previous": hex(&created.encode()), "root": hex(&root),
                "signer_identity": hex(&identity), "randomness": hex(&rng.bytes),
            }),
            json!({
                "config": hex(&rotated.encode()), "hash": hex(&rotated.hash()),
                "root": hex(new_root.expose()),
            }),
        ));
    }
    out
}

/// Inputs every implementation must reject, and with which error.
fn invalid() -> Vec<Value> {
    let suite = Suite::Aes256Gcm;
    let (_, _, payload) = payload();
    let mut rng = Recorder::new("invalid");
    let kem_public = payload.identity.kem.public_key();
    let slot = seal_recipient_slot_with(suite, &kem_public, &payload.root, &mut |b| rng.fill(b));
    let first = Member {
        verifying_key: payload.identity.signing.verifying_key(),
        kem_public,
        slots: vec![slot],
    };
    let created = create_vault_with(suite, first, &payload, &mut |b| rng.fill(b));
    let (rotated, root) =
        rotate_with(&created, &payload, &[], &mut |b| rng.fill(b)).expect("the signer is a member");
    let password_slot = |t: u32, m_kib: u32| {
        let params = Argon2Params {
            m_kib,
            t,
            p: 1,
            salt: [0; 16],
        };
        let Slot::Recipient { root } = created.members[0].slots[0].clone() else {
            unreachable!("created above");
        };
        vec![Slot::Password {
            params,
            wrapped: vec![0; 12 + 96 + 16],
            root,
        }]
    };
    let mut out = Vec::new();

    let canonical = rotated.encode();
    let mut trailing = canonical.clone();
    trailing.push(0);
    // The same version number in two bytes instead of one.
    let long_integer = [&canonical[..1], &[0x18, 0x01], &canonical[2..]].concat();
    let mut decode = |name: &str, bytes: &[u8]| {
        let error = Config::decode(bytes).expect_err(name);
        out.push(vector(
            format!("decode-config-{name}"),
            json!({ "operation": "decode_config", "config": hex(bytes) }),
            json!({ "error": format!("{error:?}") }),
        ));
    };
    decode("truncated", &canonical[..canonical.len() - 1]);
    decode("trailing-byte", &trailing);
    decode("long-integer", &long_integer);
    type Change<'a> = (&'a str, &'a dyn Fn(&mut Config));
    let changes: [Change; 13] = [
        ("unknown-version", &|c| c.format_version = 2),
        ("unknown-suite", &|c| c.suite_id = 3),
        ("weak-kdf-passes", &|c| {
            c.members[0].slots = password_slot(2, 65_536)
        }),
        ("weak-kdf-memory", &|c| {
            c.members[0].slots = password_slot(3, 65_535)
        }),
        ("excessive-kdf-memory", &|c| {
            c.members[0].slots = password_slot(3, u32::MAX)
        }),
        ("duplicate-member", &|c| {
            c.members.push(c.members[0].clone())
        }),
        ("no-slots", &|c| c.members[0].slots.clear()),
        ("short-signature", &|c| c.signature.truncate(1)),
        ("missing-previous-hash", &|c| c.prev_hash = None),
        ("previous-hash-in-first", &|c| c.seq = 0),
        ("wrong-root-count", &|c| c.wrapped_prev_roots.clear()),
        ("low-threshold", &|c| c.shorten_threshold = 42),
        ("high-threshold", &|c| c.shorten_threshold = 251),
    ];
    for (name, change) in changes {
        let mut cfg = rotated.clone();
        change(&mut cfg);
        decode(name, &cfg.encode());
    }

    let header = FileHeader {
        suite,
        kind: EntryKind::File,
        epoch: 0,
        file_id: [1; 16],
        parent_dir_id: created.vault_id,
        enc_name_hash: [2; 32],
        version: 1,
        plain_len: 1,
        key_writes: 1,
        meta_enc: vec![0; 44],
        wrapped_file_key: vec![0; 60],
        merkle_root: merkle_root(&[leaf_hash(b"0")]),
        signer: payload.identity.id(),
    };
    let entry = EntryFile {
        signature: sign_header(&header, &created.vault_id, &payload.identity.signing),
        header,
        long_name: None,
        leaves: vec![leaf_hash(b"0")],
    };
    type EntryChange<'a> = (&'a str, &'a dyn Fn(&mut EntryFile));
    let changes: [EntryChange; 8] = [
        ("short-metadata", &|e| e.header.meta_enc.truncate(43)),
        ("short-file-key", &|e| {
            e.header.wrapped_file_key.truncate(59)
        }),
        ("directory-with-content", &|e| {
            e.header.kind = EntryKind::Directory;
            e.header.meta_enc = vec![0; 52];
        }),
        ("link-with-content", &|e| e.header.kind = EntryKind::Symlink),
        ("missing-leaf", &|e| e.leaves.clear()),
        ("changed-leaf", &|e| e.leaves[0][0] ^= 1),
        ("foreign-long-name", &|e| e.long_name = Some("other".into())),
        ("short-signature", &|e| e.signature.truncate(1)),
    ];
    for (name, change) in changes {
        let mut bad = entry.clone();
        change(&mut bad);
        let error = EntryFile::decode(&bad.encode()).expect_err(name);
        out.push(vector(
            format!("decode-entry-{name}"),
            json!({ "operation": "decode_entry", "file": hex(&bad.encode()) }),
            json!({ "error": format!("{error:?}") }),
        ));
    }

    out.extend(invalid_in_place(&created, &payload));

    let mut unsigned = rotated.clone();
    unsigned.signature[0] ^= 1;
    let resealed = |change: &dyn Fn(&mut Config)| {
        let mut cfg = rotated.clone();
        change(&mut cfg);
        cfg.seal(&payload.identity, &root)
    };
    let stranger = Identity::from_seed(&Secret::from_bytes(fixed("stranger")));
    let successors = [
        ("bad-signature", unsigned),
        ("unknown-signer", rotated.clone().seal(&stranger, &root)),
        ("other-ancestor", resealed(&|c| c.prev_hash = Some([0; 32]))),
        ("skipped-version", resealed(&|c| c.seq += 1)),
        ("changed-padding", resealed(&|c| c.padding = true)),
        ("changed-threshold", resealed(&|c| c.shorten_threshold += 1)),
    ];
    for (name, next) in successors {
        let error = verify_successor(&created, &next).expect_err(name);
        out.push(vector(
            format!("successor-{name}"),
            json!({
                "operation": "verify_successor",
                "previous": hex(&created.encode()), "next": hex(&next.encode()),
            }),
            json!({ "error": format!("{error:?}") }),
        ));
    }
    out.extend(invalid_requests());
    out
}

/// Well-formed entries that do not belong where they were found.
fn invalid_in_place(cfg: &Config, me: &SlotPayload) -> Vec<Value> {
    let suite = Suite::Aes256Gcm;
    let mut rng = Recorder::new("invalid in place");
    let file_id = [1; 16];
    let file_key = Secret::from_bytes(fixed("file key"));
    let name_key = cfg.name_key(&me.root).expect("own storage");
    let keys = derive_epoch_keys(&me.root, &cfg.vault_id, cfg.epoch);
    let encrypt = |name: &str| encrypt_name(&name_key, &cfg.vault_id, name).expect("valid name");
    let (short, long) = (encrypt("short"), encrypt(&"long name ".repeat(12)));
    let hashed = shorten(&long, cfg.shorten_threshold).expect("above the threshold");

    let mut seal = |aad_kind: EntryKind, plain: &[u8]| {
        let aad = meta_aad(&file_id, aad_kind);
        aead::seal(suite, &file_key, &aad, plain, &mut |b| rng.fill(b))
    };
    let link = [&[0; 8][..], b"target"].concat();
    let good_link = seal(EntryKind::Symlink, &link);
    let null_link = seal(EntryKind::Symlink, &[&[0; 8][..], b"a\0b"].concat());
    let other_kind = seal(EntryKind::Directory, &[7; 24]);
    let root_dir = seal(EntryKind::Directory, &[&cfg.vault_id[..], &[0; 8]].concat());
    let sized_file = seal(
        EntryKind::File,
        &[&1u64.to_be_bytes()[..], &[0; 8]].concat(),
    );
    let wrapped = wrap_file_key_with(&keys, suite, &file_id, &file_key, &mut |b| rng.fill(b));
    let header = FileHeader {
        suite,
        kind: EntryKind::Symlink,
        epoch: cfg.epoch,
        file_id,
        parent_dir_id: cfg.vault_id,
        enc_name_hash: Sha256::digest(&short).into(),
        version: 1,
        plain_len: 0,
        key_writes: 1,
        meta_enc: good_link,
        wrapped_file_key: wrapped,
        merkle_root: merkle_root(&[]),
        signer: me.identity.id(),
    };
    let sign = |header: FileHeader, long_name: Option<&String>| EntryFile {
        signature: sign_header(&header, &cfg.vault_id, &me.identity.signing),
        header,
        long_name: long_name.cloned(),
        leaves: vec![],
    };
    let good = sign(header.clone(), None);
    let changed = |change: &dyn Fn(&mut FileHeader)| {
        let mut h = header.clone();
        change(&mut h);
        sign(h, None)
    };
    let mut other_storage = good.clone();
    other_storage.signature = sign_header(&header, &[0; 16], &me.identity.signing);
    let mut long_header = header.clone();
    long_header.enc_name_hash = Sha256::digest(&long).into();
    let directory = |meta: &[u8]| {
        changed(&|h| {
            h.kind = EntryKind::Directory;
            h.meta_enc = meta.to_vec();
        })
    };

    let here = cfg.vault_id;
    let open = |dir: &[u8; 16], name: &str, e: &EntryFile| {
        open_entry(cfg, &me.root, dir, name, &e.encode()).map(drop)
    };
    open(&here, &short, &good).expect("valid before the changes");
    open(&here, &hashed, &sign(long_header.clone(), Some(&long))).expect("valid long name");
    let cases = [
        ("other-storage", here, &short, other_storage),
        (
            "unknown-signer",
            here,
            &short,
            changed(&|h| h.signer = [0; 32]),
        ),
        ("future-epoch", here, &short, changed(&|h| h.epoch += 1)),
        ("other-directory", [0; 16], &short, good.clone()),
        ("other-name", here, &encrypt("other"), good.clone()),
        (
            "unneeded-long-name",
            here,
            &short,
            sign(header.clone(), Some(&short)),
        ),
        (
            "missing-long-name",
            here,
            &hashed,
            sign(long_header.clone(), None),
        ),
        (
            "long-name-on-disk",
            here,
            &long,
            sign(long_header.clone(), Some(&long)),
        ),
        (
            "metadata-of-other-kind",
            here,
            &short,
            changed(&|h| h.meta_enc = other_kind.clone()),
        ),
        (
            "null-in-link-target",
            here,
            &short,
            changed(&|h| h.meta_enc = null_link.clone()),
        ),
        ("root-as-child", here, &short, directory(&root_dir)),
        (
            "wrong-size",
            here,
            &short,
            changed(&|h| {
                h.kind = EntryKind::File;
                h.meta_enc = sized_file.clone();
            }),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, dir, disk_name, e)| {
            let error = open(&dir, disk_name, &e).expect_err(name);
            vector(
                format!("open-entry-{name}"),
                json!({
                    "operation": "open_entry", "config": hex(&cfg.encode()),
                    "root": hex(me.root.expose()), "dir_id": hex(&dir),
                    "disk_name": disk_name, "file": hex(&e.encode()),
                }),
                json!({ "error": format!("{error:?}") }),
            )
        })
        .collect()
}
