//! Changes, ways to sign in and invitation requests in order. The values in
//! between are calculated here step by step as the specification has them, and
//! must give the same file as the functions that make one.

use super::*;
use crate::{
    aead::open,
    change_set::{
        ADMIN, Body, Change, ChangeFile, Draft, EDITOR, Entry, LABEL_SIGN_CONFIG, NOBODY, OWNER,
        PublicKeys, VIEWER, file_hash, make_change_with, older_roots_aad, read_change,
    },
    header::VerifyingKey,
    identity::LABEL_ROOT,
    invitation_request::{
        InvitationRequest, LABEL_SIGN_REQUEST, MAX_INVITATION_REQUEST_LEN, read_invitation_request,
    },
    keys::hkdf_sha512,
    ways::{
        Argon2Params, LABEL_KEYFILE, LABEL_PASSWORD, LABEL_RECOVERY, LABEL_SIGN_WAYS,
        MAX_FIELDS_LEN, MAX_WAYS, MAX_WAYS_LEN, Way, WaysFile, argon2id, files_in_use,
        key_file_hash, read_ways, recovery_key_text, seal_key_file_way_with,
        seal_password_way_with, seal_recovery_way_with, signed_fields, to_replace,
    },
};
use unicode_normalization::UnicodeNormalization;

pub(super) struct Person {
    pub seed: [u8; 96],
    pub identity: Identity,
    pub keys: PublicKeys,
    pub id: [u8; 32],
}

impl Person {
    pub fn new(name: &str) -> Person {
        let seed = fixed(&format!("identity of the {name}"));
        let identity = Identity::from_seed(&Secret::from_bytes(seed));
        let keys = PublicKeys::of(&identity);
        Person {
            seed,
            id: keys.id(),
            identity,
            keys,
        }
    }
}

/// Everybody who occurs in the vectors.
pub(super) struct People {
    pub owner: Person,
    /// The Owner's identity for every day.
    pub daily: Person,
    pub admin: Person,
    pub editor: Person,
    pub viewer: Person,
    pub vault_id: [u8; 16],
}

impl People {
    pub fn new() -> People {
        let owner = Person::new("owner");
        People {
            vault_id: owner.id[..16].try_into().expect("16 of 32 bytes"),
            owner,
            daily: Person::new("owner for every day"),
            admin: Person::new("admin"),
            editor: Person::new("editor"),
            viewer: Person::new("viewer"),
        }
    }
}

/// `files` are only the hashes of headers, so any will do.
pub(super) fn some_hashes(count: usize) -> Vec<[u8; 32]> {
    let mut hashes: Vec<_> = (0..count)
        .map(|i| fixed(&format!("hash of header {i}")))
        .collect();
    hashes.sort();
    hashes
}

pub(super) fn entry(person: &Person, role: u8, mark: u8) -> Entry {
    Entry {
        keys: person.keys.clone(),
        role,
        files: (role <= VIEWER).then(Vec::new),
        mark,
    }
}

fn hexes(list: &[[u8; 32]]) -> Value {
    list.iter().map(|hash| hex(hash)).collect()
}

fn name_of(file: &[u8], extension: &str) -> String {
    format!("{}.{extension}", hex(&file_hash(file)))
}

/// A change that was made, with its vector.
pub(super) struct Told {
    pub file: Vec<u8>,
    pub change: Change,
    pub root: [u8; 32],
    vector: Value,
}

/// Several changes, each of which knows some of those before. They are not all
/// of one storage at one time: the removals stand beside each other.
pub(super) struct Story {
    pub people: People,
    pub first: Told,
    pub adding: Told,
    pub removing: Told,
    pub only_known: Told,
    others: Vec<Told>,
}

/// What a case of the story says.
#[derive(Default)]
struct Case<'a> {
    people: Vec<Entry>,
    known: Vec<&'a Told>,
    older: Vec<&'a Told>,
    to: Vec<&'a Person>,
    /// Somebody who gets the root and whose private keys nobody has.
    to_keys: Option<PublicKeys>,
    padding: Option<bool>,
    /// Hands over every list in the wrong order. The file has them in order.
    backwards: bool,
}

/// Somebody who gets the root of a change.
struct Recipient {
    id: [u8; 32],
    kem: KemPublicKey,
    /// Not there if nobody has the private keys.
    seed: Option<[u8; 96]>,
}

impl Story {
    pub fn tell() -> Story {
        let p = People::new();
        let tell = |name: &str, signer: &Person, case: Case<'_>| told(&p, name, signer, case);

        let padded = tell(
            "first-with-padding",
            &p.owner,
            Case {
                people: vec![entry(&p.owner, OWNER, 0), entry(&p.daily, ADMIN, 1)],
                to: vec![&p.owner, &p.daily],
                padding: Some(true),
                ..Case::default()
            },
        );
        // All roles from the start.
        let first = tell(
            "first-without-padding",
            &p.owner,
            Case {
                people: vec![
                    entry(&p.owner, OWNER, 0),
                    entry(&p.daily, EDITOR, 1),
                    entry(&p.admin, ADMIN, 0),
                    entry(&p.viewer, VIEWER, 0),
                ],
                to: vec![&p.owner, &p.daily, &p.admin, &p.viewer],
                padding: Some(false),
                ..Case::default()
            },
        );
        let adding = tell(
            "adding",
            &p.admin,
            Case {
                people: vec![entry(&p.editor, EDITOR, 0)],
                older: vec![&first],
                to: vec![&p.owner, &p.daily, &p.admin, &p.viewer, &p.editor],
                ..Case::default()
            },
        );
        let with_files = |role, count| Entry {
            files: Some(some_hashes(count)),
            ..entry(&p.editor, role, 0)
        };
        let less = |name: &str, role, count| {
            let mut to = vec![&p.owner, &p.daily, &p.admin, &p.viewer];
            if role != NOBODY {
                to.push(&p.editor);
            }
            tell(
                name,
                &p.admin,
                Case {
                    people: vec![with_files(role, count)],
                    older: vec![&first, &adding],
                    to,
                    ..Case::default()
                },
            )
        };
        let removing_0 = less("removing-with-0-files", NOBODY, 0);
        let removing = less("removing-with-1-file", NOBODY, 1);
        let removing_3 = less("removing-with-3-files", NOBODY, 3);
        let to_viewer = less("editor-becomes-viewer-with-2-files", VIEWER, 2);
        let everybody_left = vec![&p.owner, &p.daily, &p.admin, &p.viewer];
        let lowering = tell(
            "lowering-an-admin",
            &p.owner,
            Case {
                people: vec![entry(&p.admin, EDITOR, 0)],
                older: vec![&first, &adding, &removing],
                to: everybody_left.clone(),
                ..Case::default()
            },
        );
        // Two people in one change that is not the first.
        let moving = tell(
            "moving-mark-1",
            &p.owner,
            Case {
                people: vec![entry(&p.daily, EDITOR, 0), entry(&p.admin, ADMIN, 1)],
                older: vec![&first, &adding, &removing],
                to: everybody_left.clone(),
                ..Case::default()
            },
        );
        let nobody = tell(
            "without-people-three-older-roots",
            &p.admin,
            Case {
                older: vec![&first, &adding, &removing],
                to: everybody_left.clone(),
                ..Case::default()
            },
        );
        let only_known = tell(
            "root-only-known",
            &p.admin,
            Case {
                known: vec![&removing],
                older: vec![&first, &adding],
                to: vec![&p.owner, &p.admin],
                ..Case::default()
            },
        );
        let none_older = tell(
            "all-roots-only-known",
            &p.admin,
            Case {
                known: vec![&first, &adding],
                to: vec![&p.admin],
                ..Case::default()
            },
        );
        let odd = odd_keys(&p);
        let odd = tell(
            "adding-keys-that-look-bad-and-are-good",
            &p.admin,
            Case {
                people: vec![Entry {
                    keys: odd.clone(),
                    role: EDITOR,
                    files: None,
                    mark: 0,
                }],
                older: vec![&first],
                to: vec![&p.admin],
                to_keys: Some(odd),
                ..Case::default()
            },
        );
        let owner_again = tell(
            "owner-entry-in-a-later-change",
            &p.owner,
            Case {
                people: vec![entry(&p.owner, OWNER, 0), entry(&p.daily, EDITOR, 1)],
                known: vec![&removing],
                older: vec![&first, &adding],
                to: vec![&p.owner, &p.daily],
                padding: Some(true),
                ..Case::default()
            },
        );
        // Only a change with an entry of the Owner needs exactly one.
        let two_marks = tell(
            "mark-1-twice-without-an-entry-of-the-owner",
            &p.owner,
            Case {
                people: vec![entry(&p.daily, EDITOR, 1), entry(&p.admin, ADMIN, 1)],
                older: vec![&first],
                to: vec![&p.owner],
                ..Case::default()
            },
        );
        // The number of people takes two bytes, the length of the body five.
        let guests = (1..=24).map(|i| Person::new(&format!("guest {i}")));
        let many = tell(
            "24-people",
            &p.admin,
            Case {
                people: guests.map(|guest| entry(&guest, EDITOR, 0)).collect(),
                older: vec![&first],
                to: vec![&p.admin],
                ..Case::default()
            },
        );
        assert!(many.change.body.encode().len() > 0x1_0000);
        let backwards = tell(
            "inputs-not-in-order",
            &p.admin,
            Case {
                people: vec![
                    with_files(NOBODY, 3),
                    Entry {
                        files: Some(some_hashes(2)),
                        ..entry(&p.viewer, NOBODY, 0)
                    },
                ],
                known: vec![&removing, &to_viewer],
                older: vec![&first, &adding],
                to: vec![&p.owner, &p.daily, &p.admin],
                backwards: true,
                ..Case::default()
            },
        );
        let others = vec![
            padded,
            removing_0,
            removing_3,
            to_viewer,
            lowering,
            moving,
            nobody,
            none_older,
            odd,
            owner_again,
            two_marks,
            many,
            backwards,
        ];
        Story {
            people: p,
            first,
            adding,
            removing,
            only_known,
            others,
        }
    }

    pub fn vectors(&self) -> Vec<Value> {
        let named = [&self.first, &self.adding, &self.removing, &self.only_known];
        let all = named.into_iter().chain(&self.others);
        all.map(|told| told.vector.clone()).collect()
    }
}

/// The Ed25519 half has a part of small order, the X25519 half is zeros. Both
/// are allowed.
fn odd_keys(p: &People) -> PublicKeys {
    let (name, point, ..) = ED25519[5];
    assert!(name.starts_with("key with a part of small order"));
    let point = HEXLOWER.decode(point.as_bytes()).expect("written above");
    let signing = p.editor.keys.signing.encode();
    let kem = p.editor.keys.kem.encode();
    let signing = [&signing[..signing.len() - 32], &point].concat();
    let kem = [&kem[..kem.len() - 32], &[0; 32]].concat();
    PublicKeys {
        signing: VerifyingKey::decode(&signing).expect("a good key"),
        kem: KemPublicKey::decode(&kem).expect("a good key"),
    }
}

fn told(p: &People, name: &str, signer: &Person, case: Case<'_>) -> Told {
    let sorted = |mut list: Vec<&'_ Told>| -> Vec<([u8; 32], [u8; 32])> {
        list.sort_by_key(|told| told.change.hash);
        list.iter().map(|t| (t.change.hash, t.root)).collect()
    };
    let mut known: Vec<_> = sorted(case.known).iter().map(|(hash, _)| *hash).collect();
    let mut older = sorted(case.older);
    let mut people = case.people;
    people.sort_by_key(|entry| entry.keys.id());
    let mut to: Vec<_> = (case.to.iter())
        .map(|person| Recipient {
            id: person.id,
            kem: person.keys.kem.clone(),
            seed: Some(person.seed),
        })
        .collect();
    to.extend(case.to_keys.map(|keys| Recipient {
        id: keys.id(),
        kem: keys.kem,
        seed: None,
    }));
    to.sort_by_key(|person| person.id);
    let turn =
        |people: &mut Vec<Entry>, known: &mut Vec<_>, older: &mut Vec<_>, to: &mut Vec<_>| {
            if case.backwards {
                people.reverse();
                for files in people.iter_mut().filter_map(|entry| entry.files.as_mut()) {
                    files.reverse();
                }
                known.reverse();
                older.reverse();
                to.reverse();
            }
        };
    turn(&mut people, &mut known, &mut older, &mut to);

    let mut rng = Recorder::new(&format!("change {name}"));
    let draft = Draft {
        vault_id: p.vault_id,
        people: people.clone(),
        known: known.clone(),
        older: (older.iter())
            .map(|(hash, root)| (*hash, Secret::from_bytes(*root)))
            .collect(),
        to: to.iter().map(|to| (to.id, to.kem.clone())).collect(),
        padding: case.padding,
    };
    let (file, root) = make_change_with(draft, &signer.identity, &mut |b| rng.fill(b)).expect(name);
    let root = *root.expose();

    let people_in = people.iter().map(|entry| {
        json!({
            "verifying_key": hex(&entry.keys.signing.encode()),
            "kem_public": hex(&entry.keys.kem.encode()),
            "role": entry.role,
            "files": entry.files.as_deref().map(hexes),
            "mark": entry.mark,
        })
    });
    let to_in = to.iter().map(|to| {
        let mut person = json!({ "id": hex(&to.id), "kem_public": hex(&to.kem.encode()) });
        if let Some(seed) = &to.seed {
            person["identity"] = hex(seed).into();
        }
        person
    });
    let older_in = older
        .iter()
        .map(|(hash, root)| json!({ "change": hex(hash), "root": hex(root) }));
    let inputs = json!({
        "vault_id": hex(&p.vault_id),
        "signer_identity": hex(&signer.seed),
        "people": people_in.collect::<Value>(),
        "known": hexes(&known),
        "older": older_in.collect::<Value>(),
        "to": to_in.collect::<Value>(),
        "padding": case.padding,
        "randomness": hex(&rng.bytes),
    });
    turn(&mut people, &mut known, &mut older, &mut to);
    let expected = in_steps(p, &older, &to, &rng.bytes, &file, &root);
    let here = [signer.keys.clone()];
    let stem = hex(&file_hash(&file));
    let change = read_change(&file, &stem, &p.vault_id, &here).expect(name);
    assert_eq!(change.body.people, people, "{name}");
    Told {
        file,
        change,
        root,
        vector: vector(name, inputs, expected),
    }
}

/// "Roots" and "A change", one step after the other, from the random bytes.
/// Every value has to be in the file that was made.
fn in_steps(
    p: &People,
    older: &[([u8; 32], [u8; 32])],
    to: &[Recipient],
    randomness: &[u8],
    file: &[u8],
    made_root: &[u8; 32],
) -> Value {
    let outer = ChangeFile::decode(file).expect("it was just made");
    let body = Body::decode(&outer.body, &p.vault_id, &outer.signer).expect("it was just made");
    let mut left = randomness;
    let mut take = |len: usize| {
        let (taken, rest) = left.split_at(len);
        left = rest;
        taken
    };

    let root: [u8; 32] = take(32).try_into().expect("32 bytes");
    assert_eq!(&root, made_root);
    let keys = RootKeys::of(&Secret::from_bytes(root), &p.vault_id);
    assert_eq!(keys.check, body.root.check);
    let mut expected = json!({
        "root": hex(&root),
        "check": hex(&keys.check),
        "older_roots": null, "sealed_aad": null, "sealed_plain": null, "sealed": null,
    });
    if !older.is_empty() {
        let hashes: Vec<_> = older.iter().map(|(hash, _)| *hash).collect();
        let plain: Vec<u8> = older.iter().flat_map(|(_, root)| *root).collect();
        let aad = older_roots_aad(&p.vault_id, &hashes);
        let nonce = take(24);
        let sealed = seal_with(&keys.older_roots, &aad, &plain, &mut |b| {
            b.copy_from_slice(nonce)
        });
        assert_eq!(Some(&sealed), body.root.sealed.as_ref());
        expected["older_roots"] = hex(keys.older_roots.expose()).into();
        expected["sealed_aad"] = hex(&aad).into();
        expected["sealed_plain"] = hex(&plain).into();
        expected["sealed"] = hex(&sealed).into();
    }

    let mut wraps = Vec::new();
    assert_eq!(to.len(), body.root.wraps.len());
    for (Recipient { id, kem, .. }, in_file) in to.iter().zip(&body.root.wraps) {
        let public_key = kem.encode();
        let randomness = take(64).try_into().expect("64 bytes");
        let exchange = xwing::encapsulate(&public_key, randomness).expect("a good key");
        let kem_ct = exchange.kem_ct();
        let context = [Sha256::digest(&kem_ct), Sha256::digest(&public_key)].concat();
        let kek = hkdf_sha512::<32>(&[], &exchange.shared, LABEL_ROOT, &context);
        let nonce = take(24);
        let wrapped = seal_with(&kek, LABEL_ROOT.as_bytes(), &root, &mut |b| {
            b.copy_from_slice(nonce)
        });
        assert_eq!(
            (id, &kem_ct, &wrapped),
            (&in_file.id, &in_file.kem_ct, &in_file.wrapped_root)
        );
        wraps.push(json!({
            "id": hex(id), "kem_ct": hex(&kem_ct), "shared": hex(&exchange.shared),
            "context": hex(&context), "kek": hex(kek.expose()),
            "wrapped_root": hex(&wrapped),
        }));
    }
    assert!(left.is_empty(), "all random bytes are used");
    expected["wraps"] = wraps.into();

    let ids: Vec<_> = body.people.iter().map(|entry| entry.keys.id()).collect();
    expected["people"] = hexes(&ids);
    let signed = cbor::encode(vec![
        outer.version.into(),
        cbor::bytes(&outer.vault_id),
        cbor::bytes(&outer.signer),
        cbor::bytes(&outer.body),
    ]);
    expected["signer"] = hex(&outer.signer).into();
    expected["message"] = hex(&[LABEL_SIGN_CONFIG.as_bytes(), &signed].concat()).into();
    expected["change"] = hex(file).into();
    expected["hash"] = hex(&file_hash(file)).into();
    expected["file_name"] = name_of(file, "clc").into();
    expected
}

pub(super) const PASSWORD_TEXT: &str = "пароль e\u{301}";
pub(super) const KEY_FILE_BYTES: &[u8] = b"contents of a key file, 32 bytes";

/// The cheapest that is allowed. The three numbers differ, so that no two of
/// them can be exchanged.
pub(super) fn cost() -> Argon2Params {
    Argon2Params {
        m_kib: Argon2Params::MIN_M_KIB,
        t: Argon2Params::MIN_T,
        p: 1,
        salt: fixed("salt of a way"),
    }
}

fn cost_value(params: &Argon2Params) -> Value {
    json!({
        "m_kib": params.m_kib, "t": params.t, "p": params.p, "salt": hex(&params.salt),
    })
}

/// How a way is made.
#[derive(Clone)]
enum Making {
    Password {
        text: &'static str,
        parallelism: u32,
        key_file: bool,
    },
    RecoveryKey([u8; 32]),
    KeyFile,
    Unknown(u16, Vec<u8>),
}

impl Making {
    fn password() -> Making {
        Making::Password {
            text: PASSWORD_TEXT,
            parallelism: 1,
            key_file: false,
        }
    }
}

/// The way with what goes into it and what comes out on the way there.
fn make_way(identity: &Identity, making: &Making, rng: &mut Recorder) -> (Way, Value, Value) {
    let start = rng.bytes.len();
    let mut fill = |b: &mut [u8]| rng.fill(b);
    let hash = &key_file_hash(KEY_FILE_BYTES)[..];
    let (way, inputs, mut expected, label, ikm) = match making {
        Making::Password {
            text,
            parallelism,
            key_file,
        } => {
            let params = Argon2Params {
                p: *parallelism,
                ..cost()
            };
            let key_file = key_file.then_some(KEY_FILE_BYTES);
            let way = seal_password_way_with(identity, text, key_file, &params, &mut fill)
                .expect("the cost is allowed");
            let normalized: String = text.nfc().collect();
            let stretched = argon2id(text, &params).expect("the cost is allowed");
            let mut inputs = json!({
                "kind": 1, "password_utf8": hex(text.as_bytes()),
                "argon2": cost_value(&params),
            });
            let mut expected = json!({
                "password_nfc_utf8": hex(normalized.as_bytes()), "argon2id": hex(&stretched[..]),
            });
            let mut ikm = stretched.to_vec();
            if let Some(key_file) = key_file {
                inputs["key_file"] = hex(key_file).into();
                expected["key_file_hash"] = hex(hash).into();
                ikm.extend(hash);
            }
            (way, inputs, expected, LABEL_PASSWORD, ikm)
        }
        Making::RecoveryKey(key) => {
            let secret = Secret::from_bytes(*key);
            let way = seal_recovery_way_with(identity, &secret, &mut fill);
            let text = recovery_key_text(&secret);
            (
                way,
                json!({ "kind": 2, "recovery_key": hex(key) }),
                json!({ "recovery_key_text": *text }),
                LABEL_RECOVERY,
                key.to_vec(),
            )
        }
        Making::KeyFile => (
            seal_key_file_way_with(identity, KEY_FILE_BYTES, &mut fill),
            json!({ "kind": 3, "key_file": hex(KEY_FILE_BYTES) }),
            json!({ "key_file_hash": hex(hash) }),
            LABEL_KEYFILE,
            hash.to_vec(),
        ),
        Making::Unknown(kind, fields) => {
            let way = Way {
                kind: *kind,
                fields: fields.clone(),
            };
            let inputs = json!({ "kind": kind, "fields": hex(fields) });
            let expected = json!({ "fields": hex(fields) });
            return (way, inputs, expected);
        }
    };
    let kek = hkdf_sha512::<32>(&[], &ikm, label, &[]);
    let nonce = &rng.bytes[start..];
    let wrapped = seal_with(&kek, label.as_bytes(), identity.seed().expose(), &mut |b| {
        b.copy_from_slice(nonce)
    });
    // An array and then a byte string with a length of one byte.
    assert_eq!(way.fields[3..3 + wrapped.len()], wrapped);
    assert_eq!(
        open(&kek, label.as_bytes(), &wrapped).as_deref(),
        Ok(&identity.seed().expose()[..])
    );
    expected["ikm"] = hex(&ikm).into();
    expected["kek"] = hex(kek.expose()).into();
    expected["wrapped_identity"] = hex(&wrapped).into();
    expected["fields"] = hex(&way.fields).into();
    (way, inputs, expected)
}

/// What everybody can calculate from a file with ways.
fn ways_file_values(file: &WaysFile, mut expected: Value) -> Value {
    let fields = signed_fields(&file.vault_id, &file.member, &file.replaces, &file.ways);
    let message = [LABEL_SIGN_WAYS.as_bytes(), &cbor::encode(fields)].concat();
    let bytes = file.encode();
    expected["member_id"] = hex(&file.member).into();
    expected["message"] = hex(&message).into();
    expected["ways_file"] = hex(&bytes).into();
    expected["hash"] = hex(&file_hash(&bytes)).into();
    expected["file_name"] = name_of(&bytes, "clw").into();
    expected
}

/// `replaces` goes into the vector as it is given.
fn ways_vector(
    p: &People,
    name: &str,
    person: &Person,
    replaces: &[[u8; 32]],
    making: &[Making],
) -> (WaysFile, Value) {
    let mut rng = Recorder::new(&format!("ways {name}"));
    let (mut ways, mut inputs, mut expected) = (Vec::new(), Vec::new(), Vec::new());
    for making in making {
        let (way, i, e) = make_way(&person.identity, making, &mut rng);
        ways.push(way);
        inputs.push(i);
        expected.push(e);
    }
    let file = WaysFile::new(&person.identity, &p.vault_id, replaces.to_vec(), ways).expect(name);
    for (way, expected) in file.ways.iter().zip(&mut expected) {
        expected["tried"] = file.is_tried(way).into();
    }
    let vector = vector(
        name,
        json!({
            "vault_id": hex(&p.vault_id), "identity": hex(&person.seed),
            "replaces": hexes(replaces), "ways": inputs, "randomness": hex(&rng.bytes),
        }),
        ways_file_values(&file, json!({ "ways": expected })),
    );
    (file, vector)
}

/// A file in order with exactly `len` bytes: 16 ways of the kinds 4 to 19, which
/// version 1 does not know, and as many hashes in `replaces` as there is room for.
pub(super) fn ways_of_len(person: &Person, vault_id: &[u8; 16], len: usize) -> Vec<u8> {
    let ways = |last: usize| -> Vec<Way> {
        let way = |i: usize, len: usize| Way {
            kind: 3 + i as u16,
            fields: vec![i as u8; len],
        };
        let full = (1..MAX_WAYS).map(|i| way(i, MAX_FIELDS_LEN));
        full.chain([way(MAX_WAYS, last)]).collect()
    };
    let len_of = |count: usize, last: usize| {
        let fields = signed_fields(vault_id, &person.id, &vec![[0; 32]; count], &ways(last));
        // The signature is a byte string with a length of two bytes.
        cbor::encode(fields).len() + 3 + 3309 + 64
    };
    let count = (len - len_of(0, MAX_FIELDS_LEN / 2)) / 32;
    let last = (0..=MAX_FIELDS_LEN).find(|last| len_of(count, *last) == len);
    let ways = ways(last.expect("one of the lengths fits"));
    let mut replaces: Vec<[u8; 32]> = (0..count)
        .map(|i| fixed(&format!("replaced file {i}")))
        .collect();
    replaces.sort();
    let fields = signed_fields(vault_id, &person.id, &replaces, &ways);
    let message = cbor::encode(fields.clone());
    let signature = person.identity.signing.sign(LABEL_SIGN_WAYS, &message);
    let file = cbor::encode([fields, vec![cbor::bytes(&signature)]].concat());
    assert_eq!(file.len(), len);
    file
}

/// A file that a reader takes and that is not made in the vectors.
pub(super) fn only_read(p: &People, name: &str, person: &Person, bytes: &[u8]) -> Value {
    let stem = hex(&file_hash(bytes));
    let here = [person.keys.clone()];
    let file = read_ways(bytes, &stem, &p.vault_id, &here).expect(name);
    let ways: Vec<_> = (file.ways.iter())
        .map(|way| {
            json!({
                "kind": way.kind, "fields": hex(&way.fields), "tried": file.is_tried(way),
            })
        })
        .collect();
    vector(
        name,
        json!({
            "vault_id": hex(&p.vault_id), "identity": hex(&person.seed), "only_read": true,
        }),
        json!({
            "ways": ways, "replaces_count": file.replaces.len(), "member_id": hex(&file.member),
            "ways_file": hex(bytes), "hash": stem, "file_name": name_of(bytes, "clw"),
        }),
    )
}

pub(super) fn ways() -> Vec<Value> {
    let p = People::new();
    let recovery = fixed::<32>("recovery key");
    let unknown = |kind, len: usize| {
        let fields = (0..len).map(|i| i as u8).collect();
        Making::Unknown(kind, fields)
    };
    let (first, second, third) = (
        ways_vector(&p, "password", &p.editor, &[], &[Making::password()]),
        ways_vector(
            &p,
            "password-with-key-file",
            &p.editor,
            &[],
            &[Making::Password {
                text: PASSWORD_TEXT,
                parallelism: 1,
                key_file: true,
            }],
        ),
        ways_vector(&p, "key-file", &p.editor, &[], &[Making::KeyFile]),
    );
    // One recovery key opens both identities of the Owner. That for the Owner
    // is stored in no other way.
    let of_owner = ways_vector(
        &p,
        "recovery-key-of-the-owner",
        &p.owner,
        &[],
        &[Making::RecoveryKey(recovery)],
    );
    let of_daily = ways_vector(
        &p,
        "same-recovery-key-for-every-day",
        &p.daily,
        &[],
        &[Making::RecoveryKey(recovery)],
    );
    let kind_9 = ways_vector(
        &p,
        "kind-9-with-1024-bytes",
        &p.viewer,
        &[],
        &[unknown(9, MAX_FIELDS_LEN)],
    );
    let theirs = |files: &[&WaysFile]| {
        let files: Vec<_> = files.iter().map(|file| (*file).clone()).collect();
        to_replace(&files, &p.editor.id)
    };
    let two = theirs(&[&first.0, &third.0]);
    let several = ways_vector(
        &p,
        "several-ways-replacing-two-files",
        &p.editor,
        &two,
        &[
            Making::password(),
            Making::RecoveryKey(fixed("recovery key of the editor")),
            Making::KeyFile,
            unknown(9, 1),
            // The highest number, twice, and nothing in it.
            unknown(u16::MAX, 0),
            unknown(u16::MAX, 0),
        ],
    );
    // NFKC would make two letters of the first one.
    let ligature = ways_vector(
        &p,
        "password-that-nfkc-changes",
        &p.editor,
        &[],
        &[Making::Password {
            text: "\u{fb01}sh",
            parallelism: 1,
            key_file: false,
        }],
    );
    let parallel = ways_vector(
        &p,
        "password-with-parallelism-4",
        &p.editor,
        &[],
        &[Making::Password {
            text: PASSWORD_TEXT,
            parallelism: 4,
            key_file: false,
        }],
    );
    // No program makes such a file. Both ways would open.
    let owner_with_others = ways_vector(
        &p,
        "password-and-key-file-of-the-owner-are-not-tried",
        &p.owner,
        &[],
        &[
            Making::password(),
            Making::KeyFile,
            Making::RecoveryKey(recovery),
        ],
    );
    // Only the last file is here, and it names what that one replaced.
    let all_before = theirs(&[&several.0]);
    assert_eq!(all_before.len(), 3);
    let last = ways_vector(
        &p,
        "replacing-a-file-and-what-it-replaced",
        &p.editor,
        &all_before,
        &[Making::KeyFile],
    );
    let mut backwards = all_before;
    backwards.reverse();
    let not_in_order = ways_vector(
        &p,
        "inputs-not-in-order",
        &p.editor,
        &backwards,
        &[Making::KeyFile],
    );
    let mut out: Vec<Value> = [
        &first,
        &second,
        &third,
        &of_owner,
        &of_daily,
        &kind_9,
        &several,
        &ligature,
        &parallel,
        &owner_with_others,
        &last,
        &not_in_order,
    ]
    .map(|(_, vector)| vector.clone())
    .to_vec();

    // Nobody can pay for this here, but a reader takes it.
    let dearest = Argon2Params {
        m_kib: Argon2Params::MAX_M_KIB,
        t: Argon2Params::MAX_T,
        p: Argon2Params::MAX_P,
        salt: fixed("salt of a way"),
    };
    let way = Way {
        kind: 1,
        fields: cbor::encode(vec![
            cbor::bytes(&fixed::<136>("identity that was wrapped at a high cost")),
            dearest.m_kib.into(),
            dearest.t.into(),
            dearest.p.into(),
            cbor::bytes(&dearest.salt),
        ]),
    };
    let file = WaysFile::new(&p.editor.identity, &p.vault_id, vec![], vec![way])
        .expect("the highest cost is allowed");
    out.push(only_read(&p, "highest-cost", &p.editor, &file.encode()));
    let largest = ways_of_len(&p.viewer, &p.vault_id, MAX_WAYS_LEN);
    out.push(only_read(&p, "largest", &p.viewer, &largest));
    out.extend(refused::ways_not_tried(&p));
    out.push(refused::way_of_another_identity(&p));
    out.extend(ways_in_use(&p, [&first.0, &third.0, &several.0, &last.0]));
    out.push(fingerprint());
    out
}

/// The public keys of a member and the three forms of their fingerprint.
fn fingerprint() -> Value {
    let seed = fixed::<96>("identity");
    let keys = PublicKeys::of(&Identity::from_seed(&Secret::from_bytes(seed)));
    let print = fingerprint_bytes(&keys.kem, &keys.signing);
    vector(
        "fingerprint",
        json!({ "identity": hex(&seed) }),
        json!({
            "kem_public": hex(&keys.kem.encode()),
            "verifying_key": hex(&keys.signing.encode()),
            "fingerprint": fingerprint_groups(&print),
            "words": fingerprint_words(&print),
            "link": fingerprint_link(&print),
        }),
    )
}

/// Which files of the editor are in use, if these are here: two beside each
/// other, one that replaces both, and one that replaces all three.
fn ways_in_use(p: &People, [a, b, both, last]: [&WaysFile; 4]) -> Vec<Value> {
    let replacing = |person: &Person, replaces: Vec<[u8; 32]>| {
        let way = Way {
            kind: 9,
            fields: vec![0],
        };
        WaysFile::new(&person.identity, &p.vault_id, replaces, vec![way]).expect("in order")
    };
    let mut forged = replacing(&p.editor, vec![a.hash(), b.hash()]);
    *forged.signature.last_mut().expect("a signature") ^= 1;
    let by_another = replacing(&p.viewer, vec![a.hash(), b.hash()]);
    // It does not name what `both` names, as a new file should.
    let next = replacing(&p.editor, vec![both.hash()]);
    let cases = [
        ("in-use-none-replaces-the-other", vec![a, b], vec![a, b]),
        ("in-use-one-replaces-both", vec![a, both, b], vec![both]),
        (
            "in-use-replaced-file-still-replaces",
            vec![a, b, both, &next],
            vec![&next],
        ),
        ("in-use-file-between-is-gone", vec![a, b, last], vec![last]),
        (
            "in-use-forged-file-replaces-nothing",
            vec![a, b, &forged],
            vec![a, b],
        ),
        (
            "in-use-file-of-another-member-replaces-nothing",
            vec![a, b, &by_another],
            vec![a, b],
        ),
    ];
    let here = [p.editor.keys.clone(), p.viewer.keys.clone()];
    let mut out = Vec::new();
    for (name, files, in_use) in cases {
        let read = |file: &&WaysFile| {
            let stem = hex(&file.hash());
            read_ways(&file.encode(), &stem, &p.vault_id, &here).ok()
        };
        let valid: Vec<_> = files.iter().filter_map(read).collect();
        let mut hashes: Vec<_> = files_in_use(&valid, &p.editor.id)
            .iter()
            .map(|file| file.hash())
            .collect();
        let mut meant: Vec<_> = in_use.iter().map(|file| file.hash()).collect();
        hashes.sort();
        meant.sort();
        assert_eq!(hashes, meant, "{name}");
        let files: Vec<_> = (files.iter())
            .map(|file| {
                let bytes = file.encode();
                json!({ "file_name": name_of(&bytes, "clw"), "ways_file": hex(&bytes) })
            })
            .collect();
        out.push(vector(
            name,
            json!({
                "vault_id": hex(&p.vault_id), "member_id": hex(&p.editor.id),
                "identities": [hex(&p.editor.seed), hex(&p.viewer.seed)], "files": files,
            }),
            json!({ "in_use": hexes(&hashes) }),
        ));
    }
    out
}

/// Somebody who asks, and a file with ways of theirs.
pub(super) fn asking(p: &People) -> (Person, WaysFile) {
    let person = Person::new("one who asks");
    let way = seal_recovery_way_with(
        &person.identity,
        &Secret::from_bytes(fixed("recovery key of the one who asks")),
        &mut |b| b.copy_from_slice(&fixed::<24>("nonce of the one who asks")),
    );
    let ways = WaysFile::new(&person.identity, &p.vault_id, vec![], vec![way]).expect("in order");
    (person, ways)
}

/// A file with ways that makes the request around it `len` bytes long.
pub(super) fn ways_for_request_of_len(p: &People, person: &Person, len: usize) -> Vec<u8> {
    // All but the last three fields have the same length in every request.
    let some = vec![0; 1000];
    let fields = vec![
        1.into(),
        cbor::bytes(&p.vault_id),
        cbor::bytes(&person.keys.signing.encode()),
        cbor::bytes(&person.keys.kem.encode()),
        0.into(),
        ciborium::Value::Null,
        cbor::bytes(&some),
        cbor::bytes(&[0; 3309 + 64]),
    ];
    let around = cbor::encode(fields).len() - some.len();
    ways_of_len(person, &p.vault_id, len - around)
}

pub(super) fn requests() -> Vec<Value> {
    let p = People::new();
    let (person, ways) = asking(&p);
    let ways = ways.encode();
    let largest = ways_for_request_of_len(&p, &person, MAX_INVITATION_REQUEST_LEN);
    // The longest name: 64 bytes.
    let long = "щ".repeat(32);
    let cases = [
        ("with-ways", 1_800_000_000_000, Some("Anna"), Some(&ways)),
        ("without-ways", 1_800_000_000_000, Some("Anna"), None),
        ("without-name-and-ways", 0, None, None),
        ("longest-name-and-latest-time", u64::MAX, Some(&*long), None),
        ("largest", 0, None, Some(&largest)),
    ];
    let mut out = Vec::new();
    for (label, created_ms, name, ways) in cases {
        let ways = ways.map(|ways| &ways[..]);
        let request = InvitationRequest::new(&person.identity, &p.vault_id, created_ms, name, ways)
            .expect(label);
        let file = request.encode();
        let read = read_invitation_request(&file, &request.stem(), &p.vault_id);
        assert_eq!(read.as_ref(), Ok(&request), "{label}");
        let signed = &file[1..file.len() - (3 + 3309 + 64)];
        // The array of fields 0-6 instead of 0-7.
        let message = [LABEL_SIGN_REQUEST.as_bytes(), &[0x87], signed].concat();
        let fingerprint = request.fingerprint();
        out.push(vector(
            label,
            json!({
                "identity": hex(&person.seed), "vault_id": hex(&p.vault_id),
                "created_ms": created_ms, "name_utf8": name.map(|name| hex(name.as_bytes())),
                "ways_file": ways.map(hex),
            }),
            json!({
                "message": hex(&message),
                "request": hex(&file),
                "member_id": hex(&request.keys.id()),
                "file_name": format!("{}.clq", request.stem()),
                "fingerprint": fingerprint_groups(&fingerprint),
                "words": fingerprint_words(&fingerprint),
                "link": fingerprint_link(&fingerprint),
            }),
        ));
    }
    out
}
