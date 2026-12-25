//! Test vector generator. The output depends only on this file and the format:
//! randomness is replaced by bytes recorded in `inputs.randomness`, in the
//! order in which the operation consumes them.

mod access;
mod entries;
mod refused;
mod sets;

use std::collections::BTreeMap;

use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};

use crate::{
    aead::seal_with,
    blocks::{BLOCK_SIZE, seal_block_with},
    cbor,
    entry::{EntryFile, EntryKind, EntryMeta, padded_len, seal_meta_with},
    fingerprint::{fingerprint_bytes, fingerprint_groups, fingerprint_link, fingerprint_words},
    header::{FileHeader, leaf_hash, merkle_root, sign_header, wrap_file_key_with},
    identity::{Identity, KemPublicKey},
    keys::{LABEL_ENTRY_NAME, LABEL_FILE_WRAP, LABEL_OLDER_ROOTS, LABEL_ROOT_CHECK, RootKeys},
    names::{decrypt_name, encrypt_name, seal_name, shorten},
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
    let story = access::Story::tell();
    let invalid = [
        refused::all(&story),
        entries::refused(&story),
        invalid_names(),
    ];
    let mut files = write([
        ("blocks.json", blocks()),
        ("config.json", story.vectors()),
        ("ed25519.json", ed25519()),
        ("entries.json", entries::accepted(&story)),
        ("header.json", headers()),
        ("invalid.json", invalid.concat()),
        ("keys.json", keys()),
        ("names.json", names()),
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
    let mut out = root_keys();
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
