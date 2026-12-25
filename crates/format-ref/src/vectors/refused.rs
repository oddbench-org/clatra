//! Files that must be refused. Each has one fault and is otherwise in order:
//! it is taken from a file that is, the name fits what is in it, and the
//! signature is one over the bytes that are there.

use ciborium::Value as Cbor;

use super::{
    access::{
        KEY_FILE_BYTES, PASSWORD_TEXT, People, Person, Story, asking, cost, only_read, some_hashes,
        ways_for_request_of_len, ways_of_len,
    },
    *,
};
use crate::{
    change_set::{
        ADMIN, EDITOR, LABEL_SIGN_CONFIG, MAX_CHANGE_LEN, NOBODY, OWNER, OlderRoot, PublicKeys,
        VIEWER, file_hash, older_roots_aad, read_change,
    },
    identity::{LABEL_MEMBER, seal_root},
    invitation_request::{
        InvitationRequest, LABEL_SIGN_REQUEST, MAX_INVITATION_REQUEST_LEN, read_invitation_request,
    },
    types::FormatError,
    ways::{
        LABEL_SIGN_WAYS, MAX_FIELDS_LEN, MAX_WAYS_LEN, Way, WaysFile, open_recovery_way, read_ways,
        seal_key_file_way_with, seal_password_way_with, seal_recovery_way_with,
    },
};

pub(super) fn all(story: &Story) -> Vec<Value> {
    let mut out = Changes::new(story).all();
    out.extend(changes_that_do_not_open(story));
    out.extend(all_ways(&story.people));
    out.extend(all_requests(&story.people));
    out
}

fn array(file: &[u8]) -> Vec<Cbor> {
    let value: Cbor = ciborium::from_reader(file).expect("it is in order");
    value.into_array().expect("it is an array")
}

/// The field at the end of `path`, which counts from 0 on every level.
fn at<'a>(fields: &'a mut [Cbor], path: &[usize]) -> &'a mut Cbor {
    let (first, rest) = path.split_first().expect("a path");
    let field = &mut fields[*first];
    match rest {
        [] => field,
        _ => at(field.as_array_mut().expect("an array"), rest),
    }
}

fn items<'a>(fields: &'a mut [Cbor], path: &[usize]) -> &'a mut Vec<Cbor> {
    at(fields, path).as_array_mut().expect("an array")
}

/// Makes the byte string longer by `more` or shorter by `-more` bytes.
fn resize(field: &mut Cbor, more: isize) {
    let bytes = field.as_bytes_mut().expect("bytes");
    let len = bytes.len().checked_add_signed(more).expect("long enough");
    bytes.resize(len, 0);
}

fn sign(label: &str, signer: &Person, message: &[u8]) -> Cbor {
    Cbor::Bytes(signer.identity.signing.sign(label, message))
}

/// Signs the array of `fields` and puts the signature behind them.
fn signed(label: &str, signer: &Person, mut fields: Vec<Cbor>) -> Vec<u8> {
    let signature = sign(label, signer, &cbor::encode(fields.clone()));
    fields.push(signature);
    cbor::encode(fields)
}

/// The same with the first field, a 1, in two bytes instead of one.
fn signed_with_long_integer(label: &str, signer: &Person, fields: &[Cbor]) -> Vec<u8> {
    let long = |bytes: Vec<u8>| [&bytes[..1], &[0x18, 0x01], &bytes[2..]].concat();
    let message = long(cbor::encode(fields.to_vec()));
    let mut whole = fields.to_vec();
    whole.push(sign(label, signer, &message));
    long(cbor::encode(whole))
}

/// The same as an array without a length, which ends with a mark.
fn signed_with_open_end(label: &str, signer: &Person, fields: &[Cbor]) -> Vec<u8> {
    let open = |bytes: Vec<u8>| [&[0x9f], &bytes[1..], &[0xff]].concat();
    let message = open(cbor::encode(fields.to_vec()));
    let mut whole = fields.to_vec();
    whole.push(sign(label, signer, &message));
    open(cbor::encode(whole))
}

/// Faults that any file can have, whatever is in it.
fn faults_of_any_file(
    label: &str,
    signer: &Person,
    fields: &[Cbor],
) -> Vec<(&'static str, Vec<u8>)> {
    let good = signed(label, signer, fields.to_vec());
    let mut flipped_first = good.clone();
    let mut flipped_last = good.clone();
    let start_of_signature = good.len() - 3309 - 64;
    flipped_first[start_of_signature] ^= 1;
    *flipped_last.last_mut().expect("a signature") ^= 1;
    let mut short = good.clone();
    let mut long = good.clone();
    short.pop();
    long.push(0);
    vec![
        ("empty", Vec::new()),
        ("truncated", short),
        ("trailing-byte", long),
        ("map", vec![0xa0]),
        (
            "integer-in-two-bytes",
            signed_with_long_integer(label, signer, fields),
        ),
        (
            "array-without-length",
            signed_with_open_end(label, signer, fields),
        ),
        // An array of one byte string that says it has 4 GiB.
        (
            "bytes-that-claim-4-gib",
            [&[0x81, 0x5b, 0, 0, 0, 1, 0, 0, 0, 0][..], &[0; 90]].concat(),
        ),
        (
            "arrays-10000-deep",
            [vec![0x81; 10_000], vec![0x80]].concat(),
        ),
        // Without the field before the signature.
        (
            "missing-field",
            signed(label, signer, fields[..fields.len() - 1].to_vec()),
        ),
        // Behind the signature, which is right.
        ("extra-field", {
            let mut all = array(&good);
            all.push(Cbor::Null);
            cbor::encode(all)
        }),
        ("signature-of-3372-bytes", {
            let mut all = array(&good);
            resize(all.last_mut().expect("a signature"), -1);
            cbor::encode(all)
        }),
        ("signature-of-3374-bytes", {
            let mut all = array(&good);
            resize(all.last_mut().expect("a signature"), 1);
            cbor::encode(all)
        }),
        ("no-signature", {
            let mut all = array(&good);
            *all.last_mut().expect("a signature") = Cbor::Null;
            cbor::encode(all)
        }),
        ("ml-dsa-half-of-signature-changed", flipped_first),
        ("ed25519-half-of-signature-changed", flipped_last),
    ]
}

/// The same for a message that no encoder makes.
fn signed_bytes(label: &str, signer: &Person, message: &[u8]) -> Vec<u8> {
    let signature = cbor::encode(vec![sign(label, signer, message)]);
    // One field more, and the signature without the array around it.
    [&[message[0] + 1], &message[1..], &signature[1..]].concat()
}

/// Puts `undefined` where `null` is.
fn undefined(mut bytes: Vec<u8>, at: usize) -> Vec<u8> {
    assert_eq!(bytes[at], 0xf6, "null");
    bytes[at] = 0xf7;
    bytes
}

fn error_of<T>(name: &str, result: Result<T, FormatError>) -> Value {
    match result {
        Ok(_) => panic!("{name} is not refused"),
        Err(e) => json!({ "error": format!("{e:?}") }),
    }
}

fn stem(file: &[u8]) -> String {
    hex(&file_hash(file))
}

/// A bad key of each sort: with the half that is bad.
fn bad_keys(good: &PublicKeys) -> Vec<(&'static str, usize, Vec<u8>)> {
    let (signing, kem) = (good.signing.encode(), good.kem.encode());
    let point = |hex: &str| {
        let point = HEXLOWER.decode(hex.as_bytes()).expect("written here");
        [&signing[..signing.len() - 32], &point].concat()
    };
    // Two coefficients of 12 bits each are in three bytes, the first one in
    // the low bits. The modulus is 3329, 0xd01.
    let mut modulus = kem;
    modulus[0] = 0x01;
    modulus[1] = modulus[1] & 0xf0 | 0x0d;
    vec![
        ("ed25519-key-of-order-8", 0, point(ED25519[2].1)),
        ("ed25519-key-in-another-encoding", 0, point(ED25519[1].1)),
        (
            "ed25519-key-that-is-no-point",
            0,
            // There is no x for y = 2.
            point("0200000000000000000000000000000000000000000000000000000000000000"),
        ),
        ("ml-kem-coefficient-is-the-modulus", 1, modulus),
    ]
}

/// How a change is handed to a reader.
struct Asked<'a> {
    file: Vec<u8>,
    /// Without the extension, if it is not the right one.
    stem: Option<String>,
    vault_id: [u8; 16],
    /// Whose public keys another change gives.
    here: Option<&'a Person>,
}

struct Changes<'a> {
    story: &'a Story,
    out: Vec<Value>,
}

impl<'a> Changes<'a> {
    fn new(story: &'a Story) -> Changes<'a> {
        Changes {
            story,
            out: Vec::new(),
        }
    }

    fn add(&mut self, name: &str, asked: Asked<'_>) {
        let stem = asked.stem.unwrap_or_else(|| stem(&asked.file));
        let here: Vec<_> = asked
            .here
            .iter()
            .map(|person| person.keys.clone())
            .collect();
        let error = error_of(
            name,
            read_change(&asked.file, &stem, &asked.vault_id, &here),
        );
        let mut inputs = json!({
            "operation": "decode_change", "vault_id": hex(&asked.vault_id),
            "file_name": format!("{stem}.clc"), "change": hex(&asked.file),
        });
        if let Some(person) = asked.here {
            inputs["signer_identity"] = hex(&person.seed).into();
        }
        self.out
            .push(vector(format!("decode-change-{name}"), inputs, error));
    }

    /// Fields 0-3 of a change of version 1.
    fn outer(&self, signer: &Person, body: Vec<Cbor>) -> Vec<Cbor> {
        vec![
            1.into(),
            cbor::bytes(&self.story.people.vault_id),
            cbor::bytes(&signer.id),
            Cbor::Bytes(cbor::encode(body)),
        ]
    }

    /// A change signed as it is, by somebody whose keys another one gives.
    fn add_outer(&mut self, name: &str, signer: &Person, outer: Vec<Cbor>) {
        self.add(
            name,
            Asked {
                file: signed(LABEL_SIGN_CONFIG, signer, outer),
                stem: None,
                vault_id: self.story.people.vault_id,
                here: Some(signer),
            },
        );
    }

    fn add_body(&mut self, name: &str, signer: &Person, body: Vec<Cbor>) {
        self.add_outer(name, signer, self.outer(signer, body));
    }

    /// The first change, whose keys are its own.
    fn add_first(&mut self, name: &str, signer: &Person, body: Vec<Cbor>) {
        let gives_keys = signer.id == self.story.people.owner.id;
        self.add(
            name,
            Asked {
                file: signed(LABEL_SIGN_CONFIG, signer, self.outer(signer, body)),
                stem: None,
                vault_id: self.story.people.vault_id,
                here: (!gives_keys).then_some(signer),
            },
        );
    }

    fn all(mut self) -> Vec<Value> {
        let p = &self.story.people;
        for body in [self.small(), self.removing()] {
            let file = signed(LABEL_SIGN_CONFIG, &p.admin, self.outer(&p.admin, body));
            let here = [p.admin.keys.clone()];
            read_change(&file, &stem(&file), &p.vault_id, &here).expect("without the fault");
        }
        self.lengths();
        self.outer_form();
        self.body_form();
        self.root_form();
        self.entry_form();
        self.conditions();
        self.signers();
        self.out
    }

    /// Too large to be written down: a file of so many zeros. With one byte
    /// less the length is allowed, and only then the content is looked at.
    fn lengths(&mut self) {
        for (name, len) in [
            ("64-mib-and-1-byte", MAX_CHANGE_LEN + 1),
            ("64-mib-of-zeros", MAX_CHANGE_LEN),
        ] {
            let vault_id = self.story.people.vault_id;
            let file = vec![0; len];
            let stem = stem(&file);
            let error = error_of(name, read_change(&file, &stem, &vault_id, &[]));
            self.out.push(vector(
                format!("decode-change-{name}"),
                json!({
                    "operation": "decode_change", "vault_id": hex(&vault_id),
                    "file_name": format!("{stem}.clc"), "zeros": len,
                }),
                error,
            ));
        }
    }

    /// A small body in order: no people, one known change, two older roots, one
    /// wrapping.
    fn small(&self) -> Vec<Cbor> {
        let mut body = array(&self.story.only_known.change.body.encode());
        items(&mut body, &[2, 3]).pop();
        body
    }

    fn outer_form(&mut self) {
        let story = self.story;
        let p = &story.people;
        let good = self.outer(&p.admin, self.small());
        let add = |this: &mut Self, name: &str, file: Vec<u8>| {
            let asked = Asked {
                file,
                stem: None,
                vault_id: p.vault_id,
                here: Some(&p.admin),
            };
            this.add(name, asked);
        };
        for (name, file) in faults_of_any_file(LABEL_SIGN_CONFIG, &p.admin, &good) {
            add(self, name, file);
        }
        let changed = |field: usize, value: Cbor| {
            let mut outer = good.clone();
            outer[field] = value;
            outer
        };
        let resized = |field: usize, more: isize| {
            let mut outer = good.clone();
            resize(&mut outer[field], more);
            outer
        };
        for (name, outer) in [
            ("version-0", changed(0, 0.into())),
            ("version-65536", changed(0, 65_536.into())),
            ("version-is-text", changed(0, Cbor::Text("1".into()))),
            ("vault-id-of-15-bytes", resized(1, -1)),
            ("vault-id-of-17-bytes", resized(1, 1)),
            ("signer-of-31-bytes", resized(2, -1)),
            ("signer-of-33-bytes", resized(2, 1)),
            ("body-is-an-array", changed(3, Cbor::Array(self.small()))),
            // The body of another version is not read, so it can be anything.
            (
                "version-2",
                [&changed(0, 2.into())[..3], &[cbor::bytes(b"new")]].concat(),
            ),
            ("version-65535", changed(0, 65_535.into())),
        ] {
            self.add_outer(name, &p.admin, outer);
        }

        let file = signed(LABEL_SIGN_CONFIG, &p.admin, good.clone());
        let other_name = |stem: String, vault_id| Asked {
            file: file.clone(),
            stem: Some(stem),
            vault_id,
            here: Some(&p.admin),
        };
        let own = stem(&file);
        self.add(
            "name-of-another-change",
            other_name(stem(&story.first.file), p.vault_id),
        );
        self.add(
            "name-in-upper-case",
            other_name(own.to_uppercase(), p.vault_id),
        );
        self.add(
            "of-another-storage",
            other_name(own, fixed("another storage")),
        );
        let newer = signed(LABEL_SIGN_CONFIG, &p.admin, changed(0, 2.into()));
        for (name, vault_id, here) in [
            (
                "version-2-of-another-storage",
                fixed("another storage"),
                Some(&p.admin),
            ),
            ("version-2-nothing-gives-keys", p.vault_id, None),
        ] {
            let asked = Asked {
                file: newer.clone(),
                stem: None,
                vault_id,
                here,
            };
            self.add(name, asked);
        }

        // Each field changed after signing. What comes out is in order again.
        let mut fields = array(&file);
        let signature = fields.pop().expect("a signature");
        let resigned = |outer: Vec<Cbor>, signature: &Cbor| {
            cbor::encode([&outer[..], std::slice::from_ref(signature)].concat())
        };
        add(
            self,
            "version-changed-after-signing",
            resigned(changed(0, 2.into()), &signature),
        );
        let other_storage: [u8; 16] = fixed("another storage");
        self.add(
            "vault-id-changed-after-signing",
            Asked {
                file: resigned(changed(1, cbor::bytes(&other_storage)), &signature),
                stem: None,
                vault_id: other_storage,
                here: Some(&p.admin),
            },
        );
        self.add(
            "signer-changed-after-signing",
            Asked {
                file: resigned(changed(2, cbor::bytes(&p.daily.id)), &signature),
                stem: None,
                vault_id: p.vault_id,
                here: Some(&p.daily),
            },
        );
        let mut body = self.small();
        *at(&mut body, &[1]) = cbor::hashes(&[fixed("another change")]);
        let body = Cbor::Bytes(cbor::encode(body));
        add(
            self,
            "body-changed-after-signing",
            resigned(changed(3, body), &signature),
        );
        let message = cbor::encode(good.clone());
        for (name, label, signer) in [
            ("signed-by-another", LABEL_SIGN_CONFIG, &p.daily),
            ("signed-as-ways", LABEL_SIGN_WAYS, &p.admin),
        ] {
            let signature = sign(label, signer, &message);
            add(self, name, resigned(good.clone(), &signature));
        }
        // In another version the outer form leaves the length open, but the
        // signature is still checked in the way of version 1.
        let newer = changed(0, 2.into());
        let mut short = sign(LABEL_SIGN_CONFIG, &p.admin, &cbor::encode(newer.clone()));
        resize(&mut short, -1);
        add(
            self,
            "version-2-signature-of-3372-bytes",
            resigned(newer, &short),
        );
    }

    fn body_form(&mut self) {
        let p = &self.story.people;
        let good = self.small();
        let bytes = cbor::encode(good.clone());
        let outer = |body: Vec<u8>| {
            let mut outer = self.outer(&p.admin, Vec::new());
            outer[3] = Cbor::Bytes(body);
            outer
        };
        // The end of the body: `null` for the padding.
        // The same body without older roots, whose `sealed` is `null`. Behind it
        // are the wrappings and the padding.
        let mut none_older = good.clone();
        *at(&mut none_older, &[2, 1]) = cbor::bytes(&[]);
        *at(&mut none_older, &[2, 2]) = Cbor::Null;
        let wraps = at(&mut none_older, &[2, 3]).clone();
        let none_older = cbor::encode(none_older);
        let behind = cbor::encode(vec![wraps, Cbor::Null]).len() - 1;
        // One entry with role 2. In front of `files` are three arrays, both
        // keys and the role.
        let mut adding = self.removing();
        *at(&mut adding, &[0, 0]) = Self::entry(&p.editor, EDITOR, 0);
        let in_front = 3 + (3 + 1984) + (3 + 1216) + 1;
        let undefined_ones = [
            (
                "padding-undefined",
                undefined(bytes.clone(), bytes.len() - 1),
            ),
            (
                "sealed-undefined",
                undefined(none_older.clone(), none_older.len() - 1 - behind),
            ),
            ("files-undefined", undefined(cbor::encode(adding), in_front)),
        ]
        .map(|(name, body)| (name, outer(body)));
        let encodings = [
            ("body-empty", Vec::new()),
            ("body-truncated", bytes[..bytes.len() - 1].to_vec()),
            ("body-trailing-byte", [&bytes[..], &[0]].concat()),
            (
                "body-array-without-length",
                [&[0x9f], &bytes[1..], &[0xff]].concat(),
            ),
        ]
        .map(|(name, body)| (name, outer(body)));
        for (name, outer) in encodings.into_iter().chain(undefined_ones) {
            self.add_outer(name, &p.admin, outer);
        }
        let changed = |path: &[usize], value: Cbor| {
            let mut body = good.clone();
            *at(&mut body, path) = value;
            body
        };
        let hashes = some_hashes(2);
        let [a, b] = [hashes[0], hashes[1]];
        let list = |bytes: &[u8]| cbor::bytes(bytes);
        for (name, body) in [
            ("body-missing-field", good[..3].to_vec()),
            ("body-extra-field", [&good[..], &[Cbor::Null]].concat()),
            ("people-null", changed(&[0], Cbor::Null)),
            ("known-null", changed(&[1], Cbor::Null)),
            (
                "known-is-an-array",
                changed(&[1], Cbor::Array(vec![list(&a), list(&b)])),
            ),
            ("known-not-in-order", changed(&[1], list(&[b, a].concat()))),
            ("known-one-twice", changed(&[1], list(&[a, a].concat()))),
            ("known-of-33-bytes", changed(&[1], list(&[1; 33]))),
            ("root-null", changed(&[2], Cbor::Null)),
            ("padding-is-an-integer", changed(&[3], 0.into())),
        ] {
            self.add_body(name, &p.admin, body);
        }
    }

    fn root_form(&mut self) {
        let story = self.story;
        let p = &story.people;
        let good = array(&story.only_known.change.body.encode());
        let small = self.small();
        let edit = |change: &dyn Fn(&mut Vec<Cbor>)| {
            let mut body = small.clone();
            change(&mut body);
            body
        };
        let resized = |path: &'static [usize], more| edit(&|b| resize(at(b, path), more));
        // Two wrappings, in order, for what only two can have.
        let two = |change: &dyn Fn(&mut Vec<Cbor>)| {
            let mut body = good.clone();
            assert_eq!(items(&mut body, &[2, 3]).len(), 2);
            change(items(&mut body, &[2, 3]));
            body
        };
        let [a, b] = [0, 1].map(|i| story.only_known.change.body.root.older[i]);
        let older = |bytes: Vec<u8>| edit(&|body| *at(body, &[2, 1]) = cbor::bytes(&bytes));
        for (name, body) in [
            ("root-missing-field", edit(&|b| drop(items(b, &[2]).pop()))),
            (
                "root-extra-field",
                edit(&|b| items(b, &[2]).push(Cbor::Null)),
            ),
            ("check-of-31-bytes", resized(&[2, 0], -1)),
            ("check-of-33-bytes", resized(&[2, 0], 1)),
            // In all of these `sealed` has the length for two roots.
            ("older-not-in-order", older([b, a].concat())),
            ("older-one-twice", older([a, a].concat())),
            ("older-of-65-bytes", older([&a[..], &b, &[0xff]].concat())),
            (
                "sealed-null-with-older",
                edit(&|b| *at(b, &[2, 2]) = Cbor::Null),
            ),
            (
                "sealed-without-older",
                edit(&|b| {
                    *at(b, &[2, 1]) = cbor::bytes(&[]);
                    *at(b, &[2, 2]) = cbor::bytes(&[0; 40]);
                }),
            ),
            ("sealed-one-byte-short", resized(&[2, 2], -1)),
            ("sealed-one-byte-long", resized(&[2, 2], 1)),
            ("sealed-one-root-short", resized(&[2, 2], -32)),
            ("sealed-one-root-long", resized(&[2, 2], 32)),
            ("wraps-null", edit(&|b| *at(b, &[2, 3]) = Cbor::Null)),
            ("no-wrapping", edit(&|b| items(b, &[2, 3]).clear())),
            ("wraps-not-in-order", two(&|wraps| wraps.swap(0, 1))),
            (
                "wraps-one-person-twice",
                two(&|wraps| {
                    let id = at(wraps, &[0, 0]).clone();
                    *at(wraps, &[1, 0]) = id;
                }),
            ),
            (
                "wrapping-missing-field",
                edit(&|b| drop(items(b, &[2, 3, 0]).pop())),
            ),
            (
                "wrapping-extra-field",
                edit(&|b| items(b, &[2, 3, 0]).push(Cbor::Null)),
            ),
            ("wrapping-id-of-31-bytes", resized(&[2, 3, 0, 0], -1)),
            ("kem-ct-of-1119-bytes", resized(&[2, 3, 0, 1], -1)),
            ("kem-ct-of-1121-bytes", resized(&[2, 3, 0, 1], 1)),
            ("wrapped-root-of-71-bytes", resized(&[2, 3, 0, 2], -1)),
            ("wrapped-root-of-73-bytes", resized(&[2, 3, 0, 2], 1)),
        ] {
            self.add_body(name, &p.admin, body);
        }
    }

    /// One entry that takes the role of the editor away, signed by the admin.
    fn removing(&self) -> Vec<Cbor> {
        let mut body = array(&self.story.removing.change.body.encode());
        items(&mut body, &[2, 3]).truncate(1);
        body
    }

    fn entry(person: &Person, role: u8, mark: u8) -> Cbor {
        let files = match role {
            NOBODY | VIEWER => cbor::bytes(&[]),
            _ => Cbor::Null,
        };
        Cbor::Array(vec![
            cbor::bytes(&person.keys.signing.encode()),
            cbor::bytes(&person.keys.kem.encode()),
            role.into(),
            files,
            mark.into(),
        ])
    }

    fn entry_form(&mut self) {
        let story = self.story;
        let p = &story.people;
        let good = self.removing();
        let edit = |change: &dyn Fn(&mut Vec<Cbor>)| {
            let mut body = good.clone();
            change(items(&mut body, &[0, 0]));
            body
        };
        let set = |field: usize, value: Cbor| edit(&|entry| entry[field] = value.clone());
        let resized = |field: usize, more| edit(&|entry| resize(&mut entry[field], more));
        let hashes = some_hashes(2);
        let [a, b] = [hashes[0], hashes[1]];
        let mut cases = vec![
            ("entry-missing-field", edit(&|entry| drop(entry.pop()))),
            ("entry-extra-field", edit(&|entry| entry.push(Cbor::Null))),
            ("signing-key-of-1983-bytes", resized(0, -1)),
            ("signing-key-of-1985-bytes", resized(0, 1)),
            ("x-wing-key-of-1215-bytes", resized(1, -1)),
            ("x-wing-key-of-1217-bytes", resized(1, 1)),
            ("role-minus-1", set(2, (-1).into())),
            (
                "files-is-an-array",
                set(3, Cbor::Array(vec![cbor::bytes(&a)])),
            ),
            ("files-not-in-order", set(3, cbor::bytes(&[b, a].concat()))),
            ("files-one-twice", set(3, cbor::bytes(&[a, a].concat()))),
            ("files-of-33-bytes", set(3, cbor::bytes(&[1; 33]))),
            ("mark-is-a-boolean", set(4, Cbor::Bool(false))),
        ];
        // Condition 6.
        for (name, field, key) in bad_keys(&p.editor.keys) {
            cases.push((name, set(field, cbor::bytes(&key))));
        }
        for (name, body) in cases {
            self.add_body(name, &p.admin, body);
        }
        // By the Owner, who may give every role and a mark.
        for (name, role, mark) in [("role-5", 5, 0), ("mark-2", EDITOR, 2)] {
            let mut body = self.removing();
            *at(&mut body, &[0, 0]) = Self::entry(&p.editor, role, mark);
            self.add_body(name, &p.owner, body);
        }

        let mut two =
            [&p.editor, &p.viewer].map(|person| (person.id, Self::entry(person, NOBODY, 0)));
        two.sort_by_key(|(id, _)| *id);
        let [(_, first), (_, second)] = two;
        for (name, people) in [
            ("people-not-in-order", vec![second, first.clone()]),
            ("people-one-twice", vec![first.clone(), first]),
        ] {
            let mut body = self.removing();
            *at(&mut body, &[0]) = Cbor::Array(people);
            self.add_body(name, &p.admin, body);
        }
    }

    /// Conditions 1 to 5 for a body.
    fn conditions(&mut self) {
        let story = self.story;
        let p = &story.people;
        // The first change for the owner and one more person, with one
        // wrapping.
        let first = |people: &[(&Person, u8, u8)], padding: Cbor| {
            let mut body = array(&story.first.change.body.encode());
            items(&mut body, &[2, 3]).truncate(1);
            let mut people: Vec<_> = (people.iter())
                .map(|(person, role, mark)| (person.id, Self::entry(person, *role, *mark)))
                .collect();
            people.sort_by_key(|(id, _)| *id);
            let people = people.into_iter().map(|(_, entry)| entry);
            body[0] = Cbor::Array(people.collect());
            body[3] = padding;
            body
        };
        let (on, off) = (Cbor::Bool(true), Cbor::Bool(false));
        let owner = (&p.owner, OWNER, 0);
        let daily = (&p.daily, EDITOR, 1);
        // It is in order without the fault.
        let good = signed(
            LABEL_SIGN_CONFIG,
            &p.owner,
            self.outer(&p.owner, first(&[owner, daily], off.clone())),
        );
        read_change(&good, &stem(&good), &p.vault_id, &[]).expect("without the fault");
        let with_files = |mut body: Vec<Cbor>, person: &Person, files: Cbor| {
            let key = cbor::bytes(&person.keys.signing.encode());
            for entry in items(&mut body, &[0]) {
                let entry = entry.as_array_mut().expect("entries are arrays");
                if entry[0] == key {
                    entry[3] = files.clone();
                }
            }
            body
        };
        let empty = cbor::bytes(&[]);
        for (name, body) in [
            (
                "role-4-for-somebody-else",
                first(&[owner, daily, (&p.editor, OWNER, 0)], off.clone()),
            ),
            (
                "owner-with-role-3",
                first(&[(&p.owner, ADMIN, 0), daily], off.clone()),
            ),
            (
                "owner-with-role-0",
                first(&[(&p.owner, NOBODY, 0), daily], off.clone()),
            ),
            ("owner-without-padding", first(&[owner, daily], Cbor::Null)),
            (
                "owner-without-mark-1",
                first(&[owner, (&p.daily, EDITOR, 0)], off.clone()),
            ),
            (
                "owner-with-mark-1-twice",
                first(&[owner, daily, (&p.editor, EDITOR, 1)], on),
            ),
            (
                "mark-1-with-role-4",
                first(&[(&p.owner, OWNER, 1), (&p.daily, EDITOR, 0)], off.clone()),
            ),
            (
                "files-with-role-4",
                with_files(first(&[owner, daily], off.clone()), &p.owner, empty.clone()),
            ),
        ] {
            self.add_first(name, &p.owner, body);
        }
        // An Admin knows the change that made them one.
        let mut by_admin = first(&[owner, daily], off.clone());
        by_admin[1] = cbor::hashes(&[story.first.change.hash]);
        self.add_first("role-4-by-an-admin", &p.admin, by_admin);

        let mut padded = self.small();
        padded[3] = off;
        self.add_body("padding-without-the-owner", &p.admin, padded);
        let one = |entry: Cbor| {
            let mut body = self.removing();
            *at(&mut body, &[0, 0]) = entry;
            body
        };
        let with = |role, mark, files: Cbor| {
            let mut entry = Self::entry(&p.editor, role, mark);
            entry.as_array_mut().expect("entries are arrays")[3] = files;
            one(entry)
        };
        let mut twice = self.small();
        let known = story.only_known.change.body.root.older[0];
        *at(&mut twice, &[1]) = cbor::hashes(&[known]);
        for (name, signer, body) in [
            (
                "role-3-by-an-admin",
                &p.admin,
                one(Self::entry(&p.editor, ADMIN, 0)),
            ),
            (
                "mark-1-by-an-admin",
                &p.admin,
                one(Self::entry(&p.editor, EDITOR, 1)),
            ),
            (
                "mark-1-with-role-0",
                &p.owner,
                one(Self::entry(&p.editor, NOBODY, 1)),
            ),
            (
                "mark-1-with-role-1",
                &p.owner,
                one(Self::entry(&p.editor, VIEWER, 1)),
            ),
            (
                "no-files-with-role-0",
                &p.admin,
                with(NOBODY, 0, Cbor::Null),
            ),
            (
                "no-files-with-role-1",
                &p.admin,
                with(VIEWER, 0, Cbor::Null),
            ),
            (
                "files-with-role-2",
                &p.admin,
                with(EDITOR, 0, empty.clone()),
            ),
            ("files-with-role-3", &p.owner, with(ADMIN, 0, empty)),
            ("known-and-older", &p.admin, twice),
            // For whoever takes only an entry with role 4 for the Owner's.
            (
                "owner-with-role-0-in-a-later-change",
                &p.admin,
                one(Self::entry(&p.owner, NOBODY, 0)),
            ),
            (
                "owner-with-role-3-in-a-later-change",
                &p.owner,
                one(Self::entry(&p.owner, ADMIN, 0)),
            ),
        ] {
            self.add_body(name, signer, body);
        }
    }

    /// What step 4 says and one file can break.
    fn signers(&mut self) {
        let story = self.story;
        let p = &story.people;
        let file =
            |body: Vec<Cbor>| signed(LABEL_SIGN_CONFIG, &p.owner, self.outer(&p.owner, body));
        let asked = Asked {
            file: file(self.small()),
            stem: None,
            vault_id: p.vault_id,
            here: None,
        };
        self.add("nothing-gives-keys-of-signer", asked);
        // Neither the Owner nor made an Admin by a change it knows.
        let mut knows_none = self.small();
        *at(&mut knows_none, &[1]) = cbor::bytes(&[]);
        *at(&mut knows_none, &[2, 1]) = cbor::bytes(&[]);
        *at(&mut knows_none, &[2, 2]) = Cbor::Null;
        self.add_body("not-the-owner-and-knows-no-change", &p.admin, knows_none);
    }
}

/// Changes that are in order for everybody but the one who opens them.
fn changes_that_do_not_open(story: &Story) -> Vec<Value> {
    let p = &story.people;
    let change = &story.only_known;
    let older = [&story.first, &story.adding];
    let check_of = |hash: &[u8; 32]| {
        let told = older.iter().find(|told| told.change.hash == *hash);
        told.expect("one of the two").change.body.root.check
    };
    let hashes = &change.change.body.root.older;
    let checks: Vec<_> = hashes.iter().map(check_of).collect();
    let keys = RootKeys::of(&Secret::from_bytes(change.root), &p.vault_id);
    let mut rng = Recorder::new("changes that do not open");
    let mut sealed = |vault_id: &[u8; 16], in_aad: &[[u8; 32]], roots: [[u8; 32]; 2]| {
        let aad = older_roots_aad(vault_id, in_aad);
        cbor::bytes(&seal_with(
            &keys.older_roots,
            &aad,
            &roots.concat(),
            &mut |b| rng.fill(b),
        ))
    };
    let root_of = |hash: &[u8; 32]| {
        let told = older.iter().find(|told| told.change.hash == *hash);
        told.expect("one of the two").root
    };
    let [a, b] = [root_of(&hashes[0]), root_of(&hashes[1])];
    let without_older = older_roots_aad(&p.vault_id, &[]);
    let sealed_without_older = cbor::bytes(&seal_with(
        &keys.older_roots,
        &without_older,
        &[a, b].concat(),
        &mut |bytes| bytes.copy_from_slice(&fixed::<24>("nonce without older")),
    ));
    let sealed_values = [
        ("older-roots-exchanged", sealed(&p.vault_id, hashes, [b, a])),
        (
            "older-root-is-another",
            sealed(&p.vault_id, hashes, [fixed("no root"), b]),
        ),
        (
            "sealed-for-another-storage",
            sealed(&fixed("another storage"), hashes, [a, b]),
        ),
        ("sealed-without-older-in-it", sealed_without_older),
    ];

    let good = array(&change.change.body.encode());
    let at_admin = (change.change.body.root.wraps.iter())
        .position(|wrapping| wrapping.id == p.admin.id)
        .expect("the admin has the root");
    let mut bodies: Vec<(&str, Vec<Cbor>)> = Vec::new();
    let mut edit = |name, path: &[usize], value: &dyn Fn(&Cbor) -> Cbor| {
        let mut body = good.clone();
        let field = at(&mut body, path);
        *field = value(field);
        bodies.push((name, body));
    };
    let flipped = |field: &Cbor| {
        let mut field = field.clone();
        *field
            .as_bytes_mut()
            .expect("bytes")
            .last_mut()
            .expect("not empty") ^= 1;
        field
    };
    edit("wrapped-root-changed", &[2, 3, at_admin, 2], &flipped);
    edit("kem-ct-changed", &[2, 3, at_admin, 1], &flipped);
    edit("sealed-changed", &[2, 2], &flipped);
    edit("check-of-another-root", &[2, 0], &|_| {
        cbor::bytes(&checks[0])
    });
    for (name, value) in &sealed_values {
        edit(name, &[2, 2], &|_| value.clone());
    }
    // A whole wrapping for the admin, but with another root in it.
    let mut other_root = good.clone();
    let wrapped = seal_root(
        &p.admin.keys.kem,
        &Secret::from_bytes(fixed("no root")),
        &mut |b| b.copy_from_slice(&vec![7; b.len()]),
    );
    *at(&mut other_root, &[2, 3, at_admin, 1]) = cbor::bytes(&wrapped.kem_ct);
    *at(&mut other_root, &[2, 3, at_admin, 2]) = cbor::bytes(&wrapped.wrapped);
    bodies.push(("wrapping-gives-another-root", other_root));
    // Nothing is wrong with the last one, but one of the older changes is not
    // here.
    let missing = "older-change-is-not-here";
    bodies.push((missing, good.clone()));

    let here = [p.admin.keys.clone()];
    let mut out = Vec::new();
    for (name, body) in bodies {
        let file = signed(
            LABEL_SIGN_CONFIG,
            &p.admin,
            vec![
                1.into(),
                cbor::bytes(&p.vault_id),
                cbor::bytes(&p.admin.id),
                Cbor::Bytes(cbor::encode(body)),
            ],
        );
        let stem = stem(&file);
        let read = read_change(&file, &stem, &p.vault_id, &here).expect(name);
        let checks: Vec<_> = (hashes.iter().zip(&checks).enumerate())
            .map(|(i, (hash, check))| (*hash, (name != missing || i > 0).then_some(*check)))
            .collect();
        let older_in: Vec<_> = (checks.iter())
            .map(|(hash, check)| {
                json!({ "change": hex(hash), "check": check.map(|check| hex(&check)) })
            })
            .collect();
        let error = |e: FormatError| Value::from(format!("{e:?}"));
        let (root, older) = match read.open_root(&p.admin.identity) {
            // Nothing can be said about the others.
            Err(e) => (error(e), Value::Null),
            Ok(root) => {
                let check_of = |change: &[u8; 32]| {
                    let known = checks.iter().find(|(hash, _)| hash == change);
                    known.and_then(|(_, check)| *check)
                };
                let older = match read.open_older_roots(&root, check_of) {
                    Err(e) => hashes.iter().map(|_| error(e)).collect(),
                    Ok(older) => (older.iter())
                        .map(|older| match older {
                            OlderRoot::Fits(root) => hex(root.expose()).into(),
                            OlderRoot::DoesNotFit => error(FormatError::AuthFailed),
                            OlderRoot::Unchecked => Value::from("unchecked"),
                        })
                        .collect(),
                };
                (hex(root.expose()).into(), older)
            }
        };
        out.push(vector(
            format!("open-change-{name}"),
            json!({
                "operation": "open_change", "vault_id": hex(&p.vault_id),
                "file_name": format!("{stem}.clc"), "change": hex(&file),
                "signer_identity": hex(&p.admin.seed), "identity": hex(&p.admin.seed),
                "older": older_in,
            }),
            json!({ "root": root, "older": older }),
        ));
    }
    out
}

/// Ways of the kinds 1 to 3 that are not of their form or cost too little or too
/// much. Beside each stands a recovery key that opens.
pub(super) fn ways_not_tried(p: &People) -> Vec<Value> {
    let person = &p.editor;
    let nonce = &mut |b: &mut [u8]| b.copy_from_slice(&fixed::<24>("nonce of a way"));
    let secret = fixed("recovery key of the editor");
    let password = seal_password_way_with(&person.identity, PASSWORD_TEXT, None, &cost(), nonce)
        .expect("the cost is allowed");
    let recovery = seal_recovery_way_with(&person.identity, &Secret::from_bytes(secret), nonce);
    let key_file = seal_key_file_way_with(&person.identity, KEY_FILE_BYTES, nonce);
    let with_fields = |way: &Way, fields: Vec<u8>| Way {
        kind: way.kind,
        fields,
    };
    // The array inside `fields` of a way, changed.
    let inside = |way: &Way, change: &dyn Fn(&mut Vec<Cbor>)| {
        let mut fields = array(&way.fields);
        change(&mut fields);
        with_fields(way, cbor::encode(fields))
    };
    let costs = |field: usize, value: u32| inside(&password, &|f| f[field] = value.into());
    let cases = [
        ("password-65535-kib", costs(1, 65_535)),
        ("password-4194305-kib", costs(1, 4_194_305)),
        ("password-2-passes", costs(2, 2)),
        ("password-65-passes", costs(2, 65)),
        ("password-parallelism-0", costs(3, 0)),
        ("password-parallelism-17", costs(3, 17)),
        (
            "password-salt-of-15-bytes",
            inside(&password, &|f| resize(&mut f[4], -1)),
        ),
        (
            "password-salt-of-17-bytes",
            inside(&password, &|f| resize(&mut f[4], 1)),
        ),
        (
            "password-identity-of-135-bytes",
            inside(&password, &|f| resize(&mut f[0], -1)),
        ),
        (
            "password-missing-field",
            inside(&password, &|f| drop(f.pop())),
        ),
        (
            "password-extra-field",
            inside(&password, &|f| f.push(Cbor::Null)),
        ),
        (
            "recovery-key-identity-of-135-bytes",
            inside(&recovery, &|f| resize(&mut f[0], -1)),
        ),
        (
            "recovery-key-extra-field",
            inside(&recovery, &|f| f.push(Cbor::Null)),
        ),
        (
            "recovery-key-trailing-byte",
            with_fields(&recovery, [&recovery.fields[..], &[0]].concat()),
        ),
        ("recovery-key-empty", with_fields(&recovery, vec![])),
        (
            "key-file-identity-of-137-bytes",
            inside(&key_file, &|f| resize(&mut f[0], 1)),
        ),
        (
            "key-file-extra-field",
            inside(&key_file, &|f| f.push(Cbor::Null)),
        ),
        // The length of the identity in three bytes instead of two.
        ("key-file-length-in-three-bytes", {
            let fields = [&[0x81, 0x59, 0x00], &key_file.fields[2..]].concat();
            with_fields(&key_file, fields)
        }),
    ];
    let mut out = Vec::new();
    for (name, bad) in cases {
        let ways = vec![bad, recovery.clone()];
        let file = WaysFile::new(&person.identity, &p.vault_id, vec![], ways).expect(name);
        assert_eq!(
            [0, 1].map(|i| file.is_tried(&file.ways[i])),
            [false, true],
            "{name}"
        );
        let mut vector = only_read(p, &format!("not-tried-{name}"), person, &file.encode());
        vector["inputs"]["recovery_key"] = hex(&secret).into();
        vector["expected"]["ways"][0]["opens"] = false.into();
        vector["expected"]["ways"][1]["opens"] = true.into();
        out.push(vector);
    }
    out
}

/// The recovery key decrypts both ways of the file, but the first one holds the
/// identity of somebody else, so it counts as not opened.
pub(super) fn way_of_another_identity(p: &People) -> Value {
    let (person, other) = (&p.editor, &p.viewer);
    let secret: [u8; 32] = fixed("recovery key");
    let key = Secret::from_bytes(secret);
    let way = |identity, purpose| {
        let nonce = &mut |b: &mut [u8]| b.copy_from_slice(&fixed::<24>(purpose));
        seal_recovery_way_with(identity, &key, nonce)
    };
    let ways = vec![
        way(&other.identity, "nonce of a way to another identity"),
        way(&person.identity, "nonce of a way"),
    ];
    let file = WaysFile::new(&person.identity, &p.vault_id, vec![], ways).expect("two ways");
    let [first, second] = &file.ways[..] else {
        unreachable!()
    };
    // Nothing but the identity is wrong with the first one.
    assert!(open_recovery_way(first, &other.id, &key).is_ok());
    let opens = [first, second].map(|way| open_recovery_way(way, &file.member, &key).is_ok());
    assert_eq!(opens, [false, true]);
    let name = "recovery-key-opens-another-identity";
    let mut vector = only_read(p, name, person, &file.encode());
    vector["inputs"]["recovery_key"] = hex(&secret).into();
    for (at, opens) in opens.into_iter().enumerate() {
        vector["expected"]["ways"][at]["opens"] = opens.into();
    }
    vector
}

fn all_ways(p: &People) -> Vec<Value> {
    let person = &p.editor;
    let nonce = &mut |b: &mut [u8]| b.copy_from_slice(&fixed::<24>("nonce of a way"));
    let key = Secret::from_bytes(fixed("recovery key of the editor"));
    let recovery = seal_recovery_way_with(&person.identity, &key, nonce);
    let key_file = seal_key_file_way_with(&person.identity, KEY_FILE_BYTES, nonce);
    let way = |way: &Way| Cbor::Array(vec![way.kind.into(), cbor::bytes(&way.fields)]);
    // Fields 0-4, with one way.
    let with_way = |value: Cbor| {
        vec![
            1.into(),
            cbor::bytes(&p.vault_id),
            cbor::bytes(&person.id),
            cbor::bytes(&[]),
            Cbor::Array(vec![value]),
        ]
    };
    let good = with_way(way(&recovery));

    let mut out = Vec::new();
    let mut add = |name: &str,
                   file: &[u8],
                   other_stem: Option<String>,
                   vault_id: &[u8; 16],
                   here: Option<&Person>| {
        let stem = other_stem.unwrap_or_else(|| stem(file));
        let keys: Vec<_> = here.iter().map(|person| person.keys.clone()).collect();
        let error = error_of(name, read_ways(file, &stem, vault_id, &keys));
        let mut inputs = json!({
            "operation": "decode_ways", "vault_id": hex(vault_id),
            "file_name": format!("{stem}.clw"), "ways_file": hex(file),
        });
        if let Some(person) = here {
            inputs["signer_identity"] = hex(&person.seed).into();
        }
        out.push(vector(format!("decode-ways-{name}"), inputs, error));
    };
    let too_long = ways_of_len(person, &p.vault_id, MAX_WAYS_LEN + 1);
    add("65537-bytes", &too_long, None, &p.vault_id, Some(person));
    for (name, file) in faults_of_any_file(LABEL_SIGN_WAYS, person, &good) {
        add(name, &file, None, &p.vault_id, Some(person));
    }

    let changed = |field: usize, value: Cbor| {
        let mut fields = good.clone();
        fields[field] = value;
        fields
    };
    let resized = |field: usize, more| {
        let mut fields = good.clone();
        resize(&mut fields[field], more);
        fields
    };
    let hashes = some_hashes(2);
    let [a, b] = [hashes[0], hashes[1]];
    // Whatever comes after the version, a higher one is of a newer program.
    let newer_with_one_more = [changed(0, 2.into()), vec![Cbor::Null]].concat();
    let mut newer_with_text = changed(0, 2.into());
    newer_with_text[1] = Cbor::Text("new".into());
    let of_kind =
        |kind: Cbor, fields: &[u8]| with_way(Cbor::Array(vec![kind, cbor::bytes(fields)]));
    let cases = [
        ("version-0", changed(0, 0.into())),
        ("version-2", changed(0, 2.into())),
        ("version-2-with-one-field-more", newer_with_one_more),
        ("version-2-with-a-field-of-another-type", newer_with_text),
        ("version-65536", changed(0, 65_536.into())),
        ("vault-id-of-15-bytes", resized(1, -1)),
        ("vault-id-of-17-bytes", resized(1, 1)),
        ("member-of-31-bytes", resized(2, -1)),
        ("member-of-33-bytes", resized(2, 1)),
        ("replaces-null", changed(3, Cbor::Null)),
        (
            "replaces-not-in-order",
            changed(3, cbor::bytes(&[b, a].concat())),
        ),
        (
            "replaces-one-twice",
            changed(3, cbor::bytes(&[a, a].concat())),
        ),
        ("replaces-of-33-bytes", changed(3, cbor::bytes(&[1; 33]))),
        ("0-ways", changed(4, Cbor::Array(vec![]))),
        (
            "17-ways",
            changed(
                4,
                Cbor::Array(vec![Cbor::Array(vec![9.into(), cbor::bytes(&[])]); 17]),
            ),
        ),
        ("way-missing-field", with_way(Cbor::Array(vec![9.into()]))),
        (
            "way-extra-field",
            with_way(Cbor::Array(vec![9.into(), cbor::bytes(&[]), Cbor::Null])),
        ),
        ("kind-0", of_kind(0.into(), &[])),
        ("kind-65536", of_kind(65_536.into(), &[])),
        (
            "fields-of-1025-bytes",
            of_kind(9.into(), &[0; MAX_FIELDS_LEN + 1]),
        ),
        (
            "fields-is-an-array",
            with_way(Cbor::Array(vec![
                2.into(),
                Cbor::Array(array(&recovery.fields)),
            ])),
        ),
    ];
    for (name, fields) in cases {
        let file = signed(LABEL_SIGN_WAYS, person, fields);
        add(name, &file, None, &p.vault_id, Some(person));
    }

    let file = signed(LABEL_SIGN_WAYS, person, good.clone());
    let other_storage: [u8; 16] = fixed("another storage");
    let own = stem(&file);
    let another = signed(LABEL_SIGN_WAYS, person, with_way(way(&key_file)));
    add(
        "name-of-another-file",
        &file,
        Some(stem(&another)),
        &p.vault_id,
        Some(person),
    );
    add(
        "name-in-upper-case",
        &file,
        Some(own.to_uppercase()),
        &p.vault_id,
        Some(person),
    );
    add(
        "of-another-storage",
        &file,
        None,
        &other_storage,
        Some(person),
    );
    add(
        "nothing-gives-keys-of-member",
        &file,
        None,
        &p.vault_id,
        None,
    );

    let signature = array(&file).pop().expect("a signature");
    let resigned = |mut fields: Vec<Cbor>, signature: Cbor| {
        fields.push(signature);
        cbor::encode(fields)
    };
    let moved = resigned(changed(1, cbor::bytes(&other_storage)), signature.clone());
    add(
        "vault-id-changed-after-signing",
        &moved,
        None,
        &other_storage,
        Some(person),
    );
    let given = resigned(changed(2, cbor::bytes(&p.viewer.id)), signature.clone());
    add(
        "member-changed-after-signing",
        &given,
        None,
        &p.vault_id,
        Some(&p.viewer),
    );
    let message = cbor::encode(good.clone());
    for (name, fields, signature) in [
        (
            "replaces-changed-after-signing",
            changed(3, cbor::hashes(&[a])),
            signature.clone(),
        ),
        (
            "ways-changed-after-signing",
            changed(4, Cbor::Array(vec![way(&key_file)])),
            signature,
        ),
        (
            "signed-by-another",
            good.clone(),
            sign(LABEL_SIGN_WAYS, &p.viewer, &message),
        ),
        (
            "signed-as-a-change",
            good.clone(),
            sign(LABEL_SIGN_CONFIG, person, &message),
        ),
    ] {
        let file = resigned(fields, signature);
        add(name, &file, None, &p.vault_id, Some(person));
    }
    out
}

fn all_requests(p: &People) -> Vec<Value> {
    let (person, ways) = asking(p);
    let person = &person;
    let request = |ways: Option<&[u8]>| {
        InvitationRequest::new(&person.identity, &p.vault_id, 5, Some("Anna"), ways)
            .expect("in order")
    };
    let without = request(None);
    let good_stem = without.stem();
    let mut good = array(&without.encode());
    let signature = good.pop().expect("a signature");

    let mut out = Vec::new();
    let mut add = |name: &str, file: &[u8], stem: &str, vault_id: &[u8; 16]| {
        let error = error_of(name, read_invitation_request(file, stem, vault_id));
        out.push(vector(
            format!("decode-request-{name}"),
            json!({
                "operation": "decode_request", "vault_id": hex(vault_id),
                "file_name": format!("{stem}.clq"), "request": hex(file),
            }),
            error,
        ));
    };
    let mut fields = good.clone();
    let largest = ways_for_request_of_len(p, person, MAX_INVITATION_REQUEST_LEN + 1 - 4);
    fields[6] = cbor::bytes(&largest);
    let too_long = signed(LABEL_SIGN_REQUEST, person, fields);
    // The name "Anna" takes four bytes more than none.
    assert_eq!(too_long.len(), MAX_INVITATION_REQUEST_LEN + 1);
    add("32769-bytes", &too_long, &good_stem, &p.vault_id);
    for (name, file) in faults_of_any_file(LABEL_SIGN_REQUEST, person, &good) {
        add(name, &file, &good_stem, &p.vault_id);
    }

    let changed = |field: usize, value: Cbor| {
        let mut fields = good.clone();
        fields[field] = value;
        fields
    };
    let resized = |field: usize, more| {
        let mut fields = good.clone();
        resize(&mut fields[field], more);
        fields
    };
    let text = |text: &str| Cbor::Text(text.into());
    // Field 6, wrong in one way each.
    let of_ways = |file: &WaysFile| cbor::bytes(&file.encode());
    let another = WaysFile::new(&p.editor.identity, &p.vault_id, vec![], ways.ways.clone())
        .expect("in order");
    let elsewhere = WaysFile::new(
        &person.identity,
        &fixed("another storage"),
        vec![],
        ways.ways.clone(),
    )
    .expect("in order");
    let mut forged = ways.clone();
    *forged.signature.last_mut().expect("a signature") ^= 1;
    let mut ways_fields = array(&ways.encode());
    ways_fields.pop();
    let mut newer = ways_fields.clone();
    newer[0] = 2.into();
    let mut names_another = ways_fields.clone();
    names_another[2] = cbor::bytes(&p.editor.id);
    // Whatever comes after the version, a higher one is of a newer program.
    let newer_with_one_more = [changed(0, 2.into()), vec![Cbor::Null]].concat();
    let mut newer_with_text = changed(0, 2.into());
    newer_with_text[1] = Cbor::Text("new".into());
    let mut none = ways_fields;
    none[4] = Cbor::Array(vec![]);
    let cases = [
        ("version-0", changed(0, 0.into())),
        ("version-2", changed(0, 2.into())),
        ("version-2-with-one-field-more", newer_with_one_more),
        ("version-2-with-a-field-of-another-type", newer_with_text),
        ("version-65536", changed(0, 65_536.into())),
        ("vault-id-of-15-bytes", resized(1, -1)),
        ("vault-id-of-17-bytes", resized(1, 1)),
        ("signing-key-of-1983-bytes", resized(2, -1)),
        ("signing-key-of-1985-bytes", resized(2, 1)),
        ("x-wing-key-of-1215-bytes", resized(3, -1)),
        ("x-wing-key-of-1217-bytes", resized(3, 1)),
        ("time-minus-1", changed(4, (-1).into())),
        (
            "time-of-2-to-the-64",
            changed(
                4,
                Cbor::Tag(2, Box::new(cbor::bytes(&[1, 0, 0, 0, 0, 0, 0, 0, 0]))),
            ),
        ),
        ("name-is-bytes", changed(5, cbor::bytes(b"Anna"))),
        ("name-empty", changed(5, text(""))),
        ("name-of-65-bytes", changed(5, text(&"a".repeat(65)))),
        (
            "name-of-33-characters-in-66-bytes",
            changed(5, text(&"щ".repeat(33))),
        ),
        ("ways-empty", changed(6, cbor::bytes(&[]))),
        ("ways-of-another-person", changed(6, of_ways(&another))),
        // Signed by the one who asks, so only the identifier tells.
        (
            "ways-that-name-another-person",
            changed(
                6,
                cbor::bytes(&signed(LABEL_SIGN_WAYS, person, names_another)),
            ),
        ),
        ("ways-for-another-storage", changed(6, of_ways(&elsewhere))),
        ("ways-with-a-bad-signature", changed(6, of_ways(&forged))),
        (
            "ways-of-version-2",
            changed(6, cbor::bytes(&signed(LABEL_SIGN_WAYS, person, newer))),
        ),
        (
            "ways-without-a-way",
            changed(6, cbor::bytes(&signed(LABEL_SIGN_WAYS, person, none))),
        ),
    ];
    // The name of the file goes with the keys in it, also with bad ones.
    let stem_of = |fields: &[Cbor]| {
        let [signing, kem] = [2, 3].map(|field| fields[field].as_bytes().expect("bytes"));
        let id = Sha256::new()
            .chain_update(LABEL_MEMBER)
            .chain_update(signing)
            .chain_update(kem)
            .finalize();
        hex(&id[..16])
    };
    for (name, fields) in cases {
        let stem = stem_of(&fields);
        let file = signed(LABEL_SIGN_REQUEST, person, fields);
        add(name, &file, &stem, &p.vault_id);
    }

    // What is signed ends with the name and then `null` for the ways.
    let message = cbor::encode(good.clone());
    let end = message.len();
    let without_name = cbor::encode(changed(5, Cbor::Null));
    let mut not_utf_8 = message.clone();
    not_utf_8[end - 2] = 0xff;
    for (name, message) in [
        ("ways-undefined", undefined(message, end - 1)),
        (
            "name-undefined",
            undefined(without_name.clone(), without_name.len() - 2),
        ),
        ("name-is-not-utf-8", not_utf_8),
    ] {
        let file = signed_bytes(LABEL_SIGN_REQUEST, person, &message);
        add(name, &file, &good_stem, &p.vault_id);
    }

    // With a bad signing key no signature is valid. The name fits the keys.
    for (name, half, key) in bad_keys(&person.keys) {
        let fields = changed(2 + half, cbor::bytes(&key));
        let stem = stem_of(&fields);
        let file = signed(LABEL_SIGN_REQUEST, person, fields);
        add(name, &file, &stem, &p.vault_id);
    }

    let file = without.encode();
    let other_storage: [u8; 16] = fixed("another storage");
    add("of-another-storage", &file, &good_stem, &other_storage);
    add(
        "name-of-file-of-another",
        &file,
        &hex(&p.editor.id[..16]),
        &p.vault_id,
    );
    add(
        "name-of-file-in-upper-case",
        &file,
        &good_stem.to_uppercase(),
        &p.vault_id,
    );
    add(
        "name-of-file-with-whole-id",
        &file,
        &hex(&person.id),
        &p.vault_id,
    );

    let resigned = |mut fields: Vec<Cbor>, signature: &Cbor| {
        fields.push(signature.clone());
        cbor::encode(fields)
    };
    let moved = resigned(changed(1, cbor::bytes(&other_storage)), &signature);
    add(
        "vault-id-changed-after-signing",
        &moved,
        &good_stem,
        &other_storage,
    );
    // The keys of another person, under the name that goes with them.
    for (name, field) in [
        ("signing-key-changed-after-signing", 2),
        ("x-wing-key-changed-after-signing", 3),
    ] {
        let mut keys = person.keys.clone();
        match field {
            2 => keys.signing = p.editor.keys.signing.clone(),
            _ => keys.kem = p.editor.keys.kem.clone(),
        }
        let key = [keys.signing.encode(), keys.kem.encode()][field - 2].clone();
        let file = resigned(changed(field, cbor::bytes(&key)), &signature);
        add(name, &file, &hex(&keys.id()[..16]), &p.vault_id);
    }
    let message = cbor::encode(good.clone());
    for (name, fields, signature) in [
        (
            "time-changed-after-signing",
            changed(4, 6.into()),
            signature.clone(),
        ),
        (
            "name-changed-after-signing",
            changed(5, text("Anne")),
            signature.clone(),
        ),
        (
            "ways-changed-after-signing",
            changed(6, of_ways(&ways)),
            signature.clone(),
        ),
        (
            "signed-by-another",
            good.clone(),
            sign(LABEL_SIGN_REQUEST, &p.editor, &message),
        ),
        (
            "signed-as-a-change",
            good.clone(),
            sign(LABEL_SIGN_CONFIG, person, &message),
        ),
    ] {
        let file = resigned(fields, &signature);
        add(name, &file, &good_stem, &p.vault_id);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Faults after which there is no signature at the end of the file, or none
    /// of the right length.
    const NO_SIGNATURE: [&str; 14] = [
        "64-mib-and-1-byte",
        "64-mib-of-zeros",
        "empty",
        "truncated",
        "trailing-byte",
        "map",
        "array-without-length",
        "bytes-that-claim-4-gib",
        "arrays-10000-deep",
        "extra-field",
        "signature-of-3372-bytes",
        "signature-of-3374-bytes",
        "no-signature",
        "version-2-signature-of-3372-bytes",
    ];

    /// Whatever is refused for its form or its content has the right name and
    /// a signature over the bytes that are there. So nothing else refuses it.
    #[test]
    fn a_fault_comes_alone() {
        let story = Story::tell();
        let p = &story.people;
        let (asking, _) = asking(p);
        let everybody = [&p.owner, &p.daily, &p.admin, &p.editor, &p.viewer, &asking];
        let mut names = std::collections::BTreeSet::new();
        for v in all(&story) {
            let (i, name) = (&v["inputs"], v["name"].as_str().unwrap());
            assert!(names.insert(name.to_string()), "{name} is there twice");
            let (operation, label, field) = match i["operation"].as_str().unwrap() {
                "decode_change" => ("decode-change-", LABEL_SIGN_CONFIG, "change"),
                "open_change" => ("open-change-", LABEL_SIGN_CONFIG, "change"),
                "decode_ways" => ("decode-ways-", LABEL_SIGN_WAYS, "ways_file"),
                "decode_request" => ("decode-request-", LABEL_SIGN_REQUEST, "request"),
                other => panic!("{other}"),
            };
            let fault = name.strip_prefix(operation).unwrap();
            let Some(file) = i[field].as_str() else {
                assert!(i["zeros"].is_u64(), "{name}");
                continue;
            };
            let file = HEXLOWER.decode(file.as_bytes()).unwrap();

            let file_name = i["file_name"].as_str().unwrap();
            if operation == "decode-request-" {
                // Where the keys cannot be found, the name is that of the
                // request before the fault.
                let keys = |fields: Vec<Cbor>| {
                    let keys = [fields.get(2)?.as_bytes()?, fields.get(3)?.as_bytes()?];
                    Some([LABEL_MEMBER.as_bytes(), keys[0], keys[1]].concat())
                };
                let fields = ciborium::from_reader::<Cbor, _>(&file[..]).ok();
                let keys = fields
                    .and_then(|value| value.into_array().ok())
                    .and_then(keys);
                let id = keys.map_or(asking.id, |keys| Sha256::digest(keys).into());
                let fits = file_name == format!("{}.clq", hex(&id[..16]));
                assert_eq!(fits, !fault.starts_with("name-of-file-"), "{name}");
            } else {
                let fits = file_name.starts_with(&stem(&file));
                assert_eq!(fits, !fault.starts_with("name-"), "{name}");
            }
            if NO_SIGNATURE.contains(&fault) {
                continue;
            }
            // The array without its last field, which is the signature.
            let (front, signature) = file.split_at(file.len() - 3309 - 64);
            let (front, head) = front.split_at(front.len() - 3);
            assert_eq!(head, [0x59, 0x0d, 0x2d], "{name}");
            let message = [&[front[0] - 1], &front[1..]].concat();
            let is_signed = everybody.iter().any(|person| {
                let key = person.identity.signing.verifying_key();
                key.verify(label, &message, signature).is_ok()
            });
            let bad = v["expected"]["error"] == "BadSignature" && fault != "signed-by-another";
            assert_eq!(is_signed, !bad, "{name}");
        }
    }
}
