//! Test vector generator. The output depends only on this file and the format:
//! randomness is replaced by bytes recorded in `inputs.randomness`, in the
//! order in which the operation consumes them.

mod access;
mod refused;
mod sets;

use std::collections::BTreeMap;

use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};

use crate::{
    aead::{seal_with, sealed_len},
    blocks::{BLOCK_SIZE, seal_block_with},
    cbor,
    config::{
        Config, Member, create_vault_with, encode_slot, root_of_epoch, rotate_with,
        verify_successor,
    },
    entry::{EntryFile, EntryKind, EntryMeta, meta_aad, open_entry, padded_len, seal_meta_with},
    fingerprint::{fingerprint_bytes, fingerprint_link, fingerprint_words},
    header::{FileHeader, leaf_hash, merkle_root, sign_header, wrap_file_key_with},
    keys::{
        LABEL_ENTRY_NAME, LABEL_FILE_WRAP, LABEL_OLDER_ROOTS, LABEL_ROOT_CHECK, RootKeys,
        derive_epoch_keys,
    },
    names::{decrypt_name, encrypt_name, seal_name, shorten},
    request::{MAX_REQUEST_LEN, Request, open_request},
    slots::{
        Argon2Params, Identity, KemPublicKey, Slot, SlotPayload, fingerprint,
        seal_keyfile_slot_with, seal_password_slot_with, seal_recipient_slot_with,
        seal_recovery_slot_with,
    },
    types::{SUITE, Secret},
    xwing,
};

/// Ends the names of the vectors that depend on the suite.
const LABEL: &str = "suite2";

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

/// File name → contents, for `vectors/v1`.
pub fn generate() -> BTreeMap<&'static str, String> {
    write([
        ("keys.json", keys()),
        ("names.json", names()),
        ("blocks.json", blocks()),
        ("header.json", headers()),
        ("slots.json", slots()),
        ("config.json", configs()),
        ("request.json", requests()),
        ("invalid.json", invalid()),
    ])
}

/// The same for `vectors/next`: what the storage does not use yet.
pub fn generate_next() -> BTreeMap<&'static str, String> {
    let story = access::Story::tell();
    let mut files = write([
        ("config.json", story.vectors()),
        ("ed25519.json", ed25519()),
        ("invalid.json", refused::all(&story)),
        ("keys.json", root_keys()),
        ("request.json", access::requests()),
        ("signed-sets.json", sets::signed()),
        ("ways.json", access::ways()),
        ("xwing.json", xwings()),
    ]);
    files.insert("sets.json", in_lines(&sets::all()));
    files
}

/// One case in each line. A set is hundreds of small numbers, which would each
/// get a line of their own otherwise.
fn in_lines(vectors: &[Value]) -> String {
    let lines: Vec<_> = vectors.iter().map(Value::to_string).collect();
    format!("[\n{}\n]\n", lines.join(",\n"))
}

fn write<const N: usize>(files: [(&'static str, Vec<Value>); N]) -> BTreeMap<&'static str, String> {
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
                "config_mac": hex(k.config_mac.expose()),
                "epoch_chain": hex(k.epoch_chain.expose()),
            }),
        ));
    }
    let mut rng = Recorder::new(LABEL);
    let (kek, key) = (fixed::<32>("kek"), fixed::<32>("wrapped key"));
    let wrapped = seal_with(
        &Secret::from_bytes(kek),
        b"associated data",
        &key,
        &mut |b| rng.fill(b),
    );
    out.push(vector(
        format!("wrap-{LABEL}"),
        json!({
            "suite": SUITE, "kek": hex(&kek), "key": hex(&key),
            "aad": hex(b"associated data"), "randomness": hex(&rng.bytes),
        }),
        json!({ "wrapped": hex(&wrapped) }),
    ));
    out
}

/// The root, the storage and what is derived from both, for the vectors of
/// names and headers.
fn root_and_keys() -> ([u8; 32], [u8; 16], RootKeys) {
    let (root, vault_id) = (fixed::<32>("root"), fixed::<16>("vault id"));
    let keys = RootKeys::of(&Secret::from_bytes(root), &vault_id);
    (root, vault_id, keys)
}

fn root_keys() -> Vec<Value> {
    let vault_id = fixed::<16>("vault id");
    let roots = [fixed::<32>("root"), fixed("another root")];
    let of_root = |(i, root): (usize, &[u8; 32])| {
        let k = RootKeys::of(&Secret::from_bytes(*root), &vault_id);
        let (prk, _) = Hkdf::<Sha512>::extract(Some(&vault_id), root);
        vector(
            format!("root-keys-{}", i + 1),
            json!({ "root": hex(root), "vault_id": hex(&vault_id) }),
            json!({
                "prk": hex(&prk),
                "info": {
                    "file_wrap": hex(LABEL_FILE_WRAP.as_bytes()),
                    "older_roots": hex(LABEL_OLDER_ROOTS.as_bytes()),
                    "name_key": hex(LABEL_ENTRY_NAME.as_bytes()),
                    "check": hex(LABEL_ROOT_CHECK.as_bytes()),
                },
                "file_wrap": hex(k.file_wrap.expose()),
                "older_roots": hex(k.older_roots.expose()),
                "name_key": hex(k.name_key.expose()),
                "check": hex(&k.check),
            }),
        )
    };
    roots.iter().enumerate().map(of_root).collect()
}

/// Private key and randomness of the cases in the appendix of
/// draft-connolly-cfrg-xwing-kem-11.
const XWING_DRAFT: [[&str; 3]; 3] = [
    [
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
        "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
    ],
    [
        "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
        "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef",
        "aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
    ],
    [
        "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
        "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619",
        "f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
    ],
];

fn xwings() -> Vec<Value> {
    let bytes = |text: &str| HEXLOWER.decode(text.as_bytes()).expect("written above");
    let exchange = |e: &xwing::Exchange| {
        json!({
            "ss_m": hex(&e.ss_m), "ss_x": hex(&e.ss_x), "ct_x": hex(&e.ct_x),
            "kem_ct": hex(&e.kem_ct()), "shared": hex(&e.shared),
        })
    };
    // With what the private key stands for.
    let with_keys = |mut expected: Value, seed: &[u8; 32]| {
        let expanded = xwing::expand(seed);
        expected["d_z"] = hex(&expanded.d_z).into();
        expected["sk_x"] = hex(&expanded.sk_x).into();
        expected["public_key"] = hex(&xwing::public_key(seed)).into();
        expected
    };
    let mut out = Vec::new();
    for (i, [seed, for_ml_kem, for_x25519]) in XWING_DRAFT.iter().enumerate() {
        let seed: [u8; 32] = bytes(seed).try_into().expect("32 bytes");
        let randomness = [bytes(for_ml_kem), bytes(for_x25519)].concat();
        let randomness: [u8; 64] = randomness.try_into().expect("64 bytes");
        let made = xwing::encapsulate(&xwing::public_key(&seed), &randomness).expect("own key");
        out.push(vector(
            format!("draft-{}", i + 1),
            json!({ "seed": hex(&seed), "randomness": hex(&randomness) }),
            with_keys(exchange(&made), &seed),
        ));
    }

    let seed = fixed::<32>("X-Wing seed");
    let randomness = fixed::<64>("X-Wing randomness");
    let good = xwing::public_key(&seed);
    let at = xwing::PUBLIC_KEY_LEN - 32;
    let zeros = [&good[..at], &[0; 32]].concat();
    let made = xwing::encapsulate(&zeros, &randomness).expect("any X25519 half is good");
    out.push(vector(
        "public-x25519-half-of-zeros",
        json!({ "public_key": hex(&zeros), "randomness": hex(&randomness) }),
        exchange(&made),
    ));
    // The same for the one who decapsulates.
    let made = xwing::encapsulate(&good, &randomness).expect("own key");
    let kem_ct = [&made.ct_m[..], &[0; 32]].concat();
    let opened = xwing::decapsulate(&seed, &kem_ct[..].try_into().expect("1120 bytes"));
    out.push(vector(
        "x25519-half-of-kem-ct-of-zeros",
        json!({ "seed": hex(&seed), "kem_ct": hex(&kem_ct) }),
        with_keys(exchange(&opened), &seed),
    ));

    // Two coefficients of 12 bits each are in three bytes, the first one in
    // the low bits. The modulus is 3329, 0xd01.
    let mut modulus = good.clone();
    modulus[0] = 0x01;
    modulus[1] = modulus[1] & 0xf0 | 0x0d;
    // The last coefficient, before the 32 bytes of the seed of the matrix.
    let mut largest = good;
    largest[at - 34] |= 0xf0;
    largest[at - 33] = 0xff;
    for (name, public_key) in [
        ("first-coefficient-is-the-modulus", modulus),
        ("last-coefficient-is-4095", largest),
    ] {
        let error = KemPublicKey::decode(&public_key).expect_err(name);
        out.push(vector(
            name,
            json!({ "public_key": hex(&public_key) }),
            json!({ "error": format!("{error:?}") }),
        ));
    }
    out
}

/// Name, public key, message, signature, whether the key is good and whether
/// the signature is valid. Some of them only somebody can make who picks the
/// points, so all are written down.
const ED25519: [(&str, &str, &str, &str, bool, bool); 10] = [
    (
        "ordinary",
        "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
        "636c61747261",
        "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb20798b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
        true,
        true,
    ),
    (
        "key with y = p + 3",
        "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "636c61747261",
        "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb20798b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
        false,
        false,
    ),
    (
        "key of order 8",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "636c61747261",
        "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb20798b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
        false,
        false,
    ),
    (
        "key 1, the neutral point",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "636c61747261",
        "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb20798b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
        false,
        false,
    ),
    (
        "key 1 with the sign bit set",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "636c61747261",
        "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb20798b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
        false,
        false,
    ),
    (
        "key with a part of small order, equation holds",
        "0a06fdf8ce116e7c90d84c351a6c2769007c6bce6e082dd74eadffa304a62f08",
        "636c61747261",
        "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015ad84a0f523c575fffedbb0555913645419ba0ba358cf3f481c0c2b9a36a9b70c",
        true,
        true,
    ),
    (
        "key with a part of small order, equation holds only with the cofactor",
        "0a06fdf8ce116e7c90d84c351a6c2769007c6bce6e082dd74eadffa304a62f08",
        "636c61747261",
        "b3868b41748c1c321cde4d1ec5743e2bda83ba77cebbf5ac95015d4f217e76d2b3e0c4ddbee286a9d17b7fdaffb822c9be097b11b5b560f93475e44a910ade0e",
        true,
        false,
    ),
    (
        "R with a part of small order, equation holds only with the cofactor",
        "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
        "636c61747261",
        "06d2a8813067b6f84d8a7171829b25a1678dae10394b8ffb2b0225ff64a46940f714666fb339e5ab5d1575d1e1b3bd115dca536d72e6e0cfc4309781a936150f",
        true,
        false,
    ),
    (
        "R of small order, equation holds",
        "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
        "636c61747261",
        "010000000000000000000000000000000000000000000000000000000000000030c29d1570f03336ae30786a2593bd9ef1dc6862e60aab8c4f1cb5805f48330e",
        true,
        false,
    ),
    (
        "S plus the group order",
        "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
        "636c61747261",
        "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb2078587dc49635d554c6f3d45de0f2d163e0d516656e60292b6d5fc21a9d4b4c412",
        true,
        false,
    ),
];

fn ed25519() -> Vec<Value> {
    ED25519
        .into_iter()
        .map(|(name, public_key, message, signature, good, valid)| {
            let mut expected = json!({ "key": if good { "good" } else { "bad" } });
            if good {
                expected["signature"] = if valid { "valid" } else { "invalid" }.into();
            }
            vector(
                name,
                json!({ "public_key": public_key, "message": message, "signature": signature }),
                expected,
            )
        })
        .collect()
}

fn names() -> Vec<Value> {
    let (root, vault_id, keys) = root_and_keys();
    let (key, dir) = (&keys.name_key, fixed::<16>("directory"));
    let case = |label: &str, name: &str, encrypted: String| {
        let normalized = decrypt_name(key, &dir, &encrypted).expect("own output");
        vector(
            label,
            json!({
                "root": hex(&root), "vault_id": hex(&vault_id),
                "name_key": hex(key.expose()), "parent_dir_id": hex(&dir),
                "name_utf8": hex(name.as_bytes()),
            }),
            json!({
                "normalized": normalized, "shortened": shorten(&encrypted),
                "encrypted": encrypted,
            }),
        )
    };
    let mut out: Vec<Value> = [
        ("ascii", "report.txt"),
        ("decomposed", "e\u{301}.txt"),
        ("composed", "\u{e9}.txt"),
        ("cyrillic", "Отчёт.pdf"),
        ("shortened", &"long name ".repeat(12)),
        // No encrypted name has 141 characters.
        ("140-characters", &"n".repeat(89)),
        ("142-characters", &"n".repeat(90)),
        // 1536 bytes, of which 1024 are left after normalization.
        ("longest", &"e\u{301}".repeat(512)),
        ("private-use", "\u{e000}.txt"),
    ]
    .into_iter()
    .map(|(label, name)| {
        let encrypted = encrypt_name(key, &dir, name).expect("valid name");
        case(label, name, encrypted)
    })
    .collect();
    // With a code point that no version of Unicode assigns.
    let name = "\u{e9}\u{ffff}";
    let mut unknown = case("unknown-code-point", name, seal_name(key, &dir, name));
    unknown["inputs"]["only_read"] = true.into();
    out.push(unknown);
    out
}

/// Names that nobody may make.
fn invalid_names() -> Vec<Value> {
    let (_, _, keys) = root_and_keys();
    let dir = fixed::<16>("directory");
    [
        ("empty", ""),
        ("dot", "."),
        ("two-dots", ".."),
        ("slash", "a/b"),
        ("zero-byte", "a\0b"),
        ("1025-bytes", &"n".repeat(1025)),
        // 513 bytes, which become 1026.
        ("1026-bytes-when-normalized", &"\u{958}".repeat(171)),
        ("unknown-code-point", "a\u{ffff}"),
    ]
    .into_iter()
    .map(|(label, name)| {
        let error = encrypt_name(&keys.name_key, &dir, name).expect_err(label);
        vector(
            format!("encrypt-name-{label}"),
            json!({
                "operation": "encrypt_name", "name_key": hex(keys.name_key.expose()),
                "parent_dir_id": hex(&dir), "name_utf8": hex(name.as_bytes()),
            }),
            json!({ "error": format!("{error:?}") }),
        )
    })
    .collect()
}

fn blocks() -> Vec<Value> {
    let (key, file_id) = (fixed::<32>("file key"), fixed::<16>("file id"));
    let mut out = Vec::new();
    for (index, plaintext) in [(0, &b""[..]), (1, b"a"), (1 << 40, b"block contents")] {
        let mut rng = Recorder::new(&format!("block {LABEL} {index}"));
        let sealed = seal_block_with(
            &Secret::from_bytes(key),
            &file_id,
            index,
            plaintext,
            &mut |b| rng.fill(b),
        );
        out.push(vector(
            format!("{LABEL}-index-{index}"),
            json!({
                "suite": SUITE, "file_key": hex(&key), "file_id": hex(&file_id),
                "index": index, "plaintext": hex(plaintext),
                "randomness": hex(&rng.bytes),
            }),
            json!({ "sealed": hex(&sealed), "leaf_hash": hex(&leaf_hash(&sealed)) }),
        ));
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
    let (root, vault_id, keys) = root_and_keys();
    let (file_key, file_id) = (fixed::<32>("file key"), fixed::<16>("file id"));
    let long_name = encrypt_name(
        &keys.name_key,
        &fixed("directory"),
        &"long name ".repeat(12),
    )
    .expect("valid name");
    let short_name =
        encrypt_name(&keys.name_key, &fixed("directory"), "short").expect("valid name");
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
    for meta in &metas {
        let kind = meta.kind();
        let name = match kind {
            EntryKind::Directory => &short_name,
            _ => &long_name,
        };
        let mut rng = Recorder::new(&format!("header {LABEL} {kind:?}"));
        let key = Secret::from_bytes(file_key);
        let wrapped = wrap_file_key_with(&keys, &file_id, &key, &mut |b| rng.fill(b));
        let meta_enc =
            seal_meta_with(&key, &file_id, meta, &mut |b| rng.fill(b)).expect("valid metadata");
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
            kind,
            root: fixed("change"),
            file_id,
            parent_dir_id: fixed("directory"),
            enc_name_hash: Sha256::digest(name).into(),
            version: 7,
            plain_len,
            meta_enc,
            wrapped_file_key: wrapped,
            merkle_root: merkle_root(&leaves),
            signer: Identity::from_seed(&Secret::from_bytes(identity)).id(),
        };
        let entry = EntryFile {
            signature: sign_header(&h, &vault_id, &signing),
            header: h.clone(),
            long_name: shorten(name).map(|_| name.clone()),
            leaves: leaves.clone(),
        };
        out.push(vector(
            format!("entry-{kind:?}-{LABEL}").to_lowercase(),
            json!({
                "suite": SUITE, "kind": kind as u8, "root": hex(&root),
                "vault_id": hex(&vault_id), "change": hex(&h.root), "file_key": hex(&file_key),
                "file_id": hex(&file_id), "parent_dir_id": hex(&h.parent_dir_id),
                "encrypted_name": name, "version": h.version,
                "plain_len": h.plain_len, "meta": meta_json,
                "leaves": leaves.iter().map(|l| hex(l)).collect::<Vec<_>>(),
                "signer_identity": hex(&identity), "randomness": hex(&rng.bytes),
            }),
            json!({
                "file_wrap": hex(keys.file_wrap.expose()),
                "header": hex(&h.encode()), "header_hash": hex(&h.hash()),
                "signer": hex(&h.signer),
                "verifying_key": hex(&signing.verifying_key().encode()),
                "signature": hex(&entry.signature), "file": hex(&entry.encode()),
            }),
        ));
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
    for kind in [
        "password",
        "password-keyfile",
        "recovery",
        "keyfile",
        "recipient",
    ] {
        let mut rng = Recorder::new(&format!("slot {LABEL} {kind}"));
        let mut fill = |b: &mut [u8]| rng.fill(b);
        let mut inputs = json!({
            "suite": SUITE, "root": hex(&root), "identity": hex(&identity),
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
            seal_password_slot_with(password, keyfile, params, &payload, &mut fill)
                .expect("valid parameters")
        };
        let slot = match kind {
            "password" => password_slot(None),
            "password-keyfile" => password_slot(Some(keyfile)),
            "recovery" => {
                inputs["recovery_key"] = hex(&recovery).into();
                let key = Secret::from_bytes(recovery);
                seal_recovery_slot_with(&key, &payload, &mut fill)
            }
            "keyfile" => {
                inputs["keyfile"] = hex(keyfile).into();
                seal_keyfile_slot_with(keyfile, &payload, &mut fill)
            }
            _ => seal_recipient_slot_with(&kem, &payload.root, &mut fill),
        };
        inputs["randomness"] = hex(&rng.bytes).into();
        let fields = encode_slot(&slot).into_array().expect("slots are arrays");
        let slot = hex(&cbor::encode(fields));
        out.push(vector(
            format!("{kind}-{LABEL}"),
            inputs,
            json!({ "slot": slot }),
        ));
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
    let (root, identity, payload) = payload();
    let member = |rng: &mut Recorder| {
        let kem_public = payload.identity.kem.public_key();
        let root = &payload.root;
        Member {
            verifying_key: payload.identity.signing.verifying_key(),
            slots: vec![seal_recipient_slot_with(&kem_public, root, &mut |b| {
                rng.fill(b)
            })],
            kem_public,
        }
    };
    let mut rng = Recorder::new(&format!("create {LABEL}"));
    let first = member(&mut rng);
    let created = create_vault_with(first, &payload, &mut |b| rng.fill(b));
    out.push(vector(
        format!("create-{LABEL}"),
        json!({
            "suite": SUITE, "root": hex(&root), "signer_identity": hex(&identity),
            "randomness": hex(&rng.bytes),
        }),
        json!({
            "config": hex(&created.encode()), "hash": hex(&created.hash()),
            "root": hex(&root),
        }),
    ));

    let mut rng = Recorder::new(&format!("rotate {LABEL}"));
    let (rotated, new_root) =
        rotate_with(&created, &payload, &[], &mut |b| rng.fill(b)).expect("the signer is a member");
    out.push(vector(
        format!("rotate-{LABEL}"),
        json!({
            "suite": SUITE, "previous": hex(&created.encode()), "root": hex(&root),
            "signer_identity": hex(&identity), "randomness": hex(&rng.bytes),
        }),
        json!({
            "config": hex(&rotated.encode()), "hash": hex(&rotated.hash()),
            "root": hex(new_root.expose()),
        }),
    ));
    out
}

/// Inputs every implementation must reject, and with which error.
fn invalid() -> Vec<Value> {
    let (_, _, payload) = payload();
    let mut rng = Recorder::new("invalid");
    let kem_public = payload.identity.kem.public_key();
    let slot = seal_recipient_slot_with(&kem_public, &payload.root, &mut |b| rng.fill(b));
    let first = Member {
        verifying_key: payload.identity.signing.verifying_key(),
        kem_public,
        slots: vec![slot],
    };
    let created = create_vault_with(first, &payload, &mut |b| rng.fill(b));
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
            wrapped: vec![0; sealed_len(96)],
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
    let changes: [Change; 12] = [
        ("unknown-version", &|c| c.format_version = 2),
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
    // The suite follows the start of the array, the version and the id.
    for (name, suite) in [("suite-1", 1), ("unknown-suite", 3)] {
        let mut bytes = canonical.clone();
        bytes[1 + 1 + 17] = suite;
        decode(name, &bytes);
    }

    let header = FileHeader {
        kind: EntryKind::File,
        root: root_of_epoch(0),
        file_id: [1; 16],
        parent_dir_id: created.vault_id,
        enc_name_hash: [2; 32],
        version: 1,
        plain_len: 1,
        meta_enc: vec![0; sealed_len(16)],
        wrapped_file_key: vec![0; sealed_len(32)],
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
        ("short-metadata", &|e| {
            e.header.meta_enc.truncate(sealed_len(16) - 1)
        }),
        ("short-file-key", &|e| {
            e.header.wrapped_file_key.truncate(sealed_len(32) - 1)
        }),
        ("directory-with-content", &|e| {
            e.header.kind = EntryKind::Directory;
            e.header.meta_enc = vec![0; sealed_len(24)];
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
    // The header is the first field of the file, after the start of its array
    // and the length of the header; the suite follows the start of its own.
    for (name, suite) in [("suite-1", 1), ("unknown-suite", 3)] {
        let mut bytes = entry.encode();
        assert_eq!(bytes[5], 2, "the suite of the header");
        bytes[5] = suite;
        let error = EntryFile::decode(&bytes).expect_err(name);
        out.push(vector(
            format!("decode-entry-{name}"),
            json!({ "operation": "decode_entry", "file": hex(&bytes) }),
            json!({ "error": format!("{error:?}") }),
        ));
    }

    out.extend(invalid_forms(&entry, &created.vault_id, &payload.identity));
    out.extend(invalid_names());

    // In epoch 1, so that a number read from the wrong end is told apart.
    let me = SlotPayload {
        root: Secret::from_bytes(*root.expose()),
        identity: Identity::from_seed(&payload.identity.seed()),
    };
    out.extend(invalid_in_place(&rotated, &me));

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

/// Header files in which only the form of the header is wrong: the signature is
/// one over the bytes that are there.
fn invalid_forms(entry: &EntryFile, vault_id: &[u8; 16], signer: &Identity) -> Vec<Value> {
    let header = ciborium::from_reader::<ciborium::Value, _>(&entry.header.encode()[..])
        .expect("it was just encoded");
    let fields = header.into_array().expect("headers are arrays");
    let with = |change: &dyn Fn(&mut Vec<ciborium::Value>)| {
        let mut fields = fields.clone();
        change(&mut fields);
        cbor::encode(fields)
    };
    let root = |len: usize| with(&|f| f[2] = cbor::bytes(&vec![7; len]));
    let cases = [
        // `[suite, kind, epoch, file_id, parent_dir_id, H(enc), version,
        // plain_len, key_writes, meta, file key, tree, signer]`
        (
            "header-from-before",
            with(&|f| {
                f[2] = 1.into();
                f.insert(8, 0.into());
            }),
        ),
        ("root-of-31-bytes", root(31)),
        ("root-of-33-bytes", root(33)),
        ("header-missing-field", with(&|f| drop(f.pop()))),
        (
            "header-extra-field",
            with(&|f| f.push(ciborium::Value::Null)),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, header)| {
            let message = [&vault_id[..], &header].concat();
            let signature = signer.signing.sign("clatra/v1/sign-file", &message);
            let file = cbor::encode(vec![
                cbor::bytes(&header),
                cbor::bytes(&signature),
                ciborium::Value::Null,
                cbor::bytes(&entry.leaves.concat()),
            ]);
            let error = EntryFile::decode(&file).expect_err(name);
            vector(
                format!("decode-entry-{name}"),
                json!({ "operation": "decode_entry", "file": hex(&file) }),
                json!({ "error": format!("{error:?}") }),
            )
        })
        .collect()
}

/// Well-formed entries that do not belong where they were found.
fn invalid_in_place(cfg: &Config, me: &SlotPayload) -> Vec<Value> {
    let mut rng = Recorder::new("invalid in place");
    let file_id = [1; 16];
    let file_key = Secret::from_bytes(fixed("file key"));
    let name_key = cfg.name_key(&me.root).expect("own storage");
    let keys = RootKeys::of(&me.root, &cfg.vault_id);
    let encrypt = |name: &str| encrypt_name(&name_key, &cfg.vault_id, name).expect("valid name");
    let (short, long) = (encrypt("short"), encrypt(&"long name ".repeat(12)));
    let hashed = shorten(&long).expect("above the threshold");

    let mut seal = |aad_kind: EntryKind, plain: &[u8]| {
        let aad = meta_aad(&file_id, aad_kind);
        seal_with(&file_key, &aad, plain, &mut |b| rng.fill(b))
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
    let wrapped = wrap_file_key_with(&keys, &file_id, &file_key, &mut |b| rng.fill(b));
    // It is known too, but the header does not name it.
    let earlier = cfg.epoch_root(&me.root, 0).expect("own storage");
    let earlier = RootKeys::of(&earlier, &cfg.vault_id);
    let wrapped_earlier = wrap_file_key_with(&earlier, &file_id, &file_key, &mut |b| rng.fill(b));
    let header = FileHeader {
        kind: EntryKind::Symlink,
        root: root_of_epoch(cfg.epoch),
        file_id,
        parent_dir_id: cfg.vault_id,
        enc_name_hash: Sha256::digest(&short).into(),
        version: 1,
        plain_len: 0,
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
    let header_named = |enc: &str| FileHeader {
        enc_name_hash: Sha256::digest(enc).into(),
        ..header.clone()
    };
    let named = |enc: &str| sign(header_named(enc), None);
    let long_header = header_named(&long);
    // Names that another member could have written.
    let seal_any = |name: &str| seal_name(&name_key, &cfg.vault_id, name);
    let (decomposed, slash) = (seal_any("e\u{301}"), seal_any("a/b"));
    let unknown = seal_any("e\u{301}\u{ffff}");
    let too_long = seal_any(&"n".repeat(1025));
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
        (
            "future-epoch",
            here,
            &short,
            changed(&|h| h.root = root_of_epoch(cfg.epoch + 1)),
        ),
        // The last four bytes are those of the present epoch.
        (
            "root-of-no-epoch",
            here,
            &short,
            changed(&|h| h.root[0] = 1),
        ),
        (
            "key-under-another-root",
            here,
            &short,
            changed(&|h| h.wrapped_file_key = wrapped_earlier.clone()),
        ),
        ("name-not-normalized", here, &decomposed, named(&decomposed)),
        (
            "unknown-code-point-not-normalized",
            here,
            &unknown,
            named(&unknown),
        ),
        ("name-with-slash", here, &slash, named(&slash)),
        (
            "name-of-1025-bytes",
            here,
            &shorten(&too_long).expect("above the threshold"),
            sign(header_named(&too_long), Some(&too_long)),
        ),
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
