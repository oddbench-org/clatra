//! Files of who has access that were damaged and then signed again by the right
//! person: what is wrong with them only the form can tell. Core and the
//! reference must say the same about each.

use std::{collections::BTreeSet, fs, path::Path, sync::LazyLock};

use ciborium::Value as Cbor;
use clatra_core::{
    FormatError,
    identity::Identity,
    people::{ChangeFile, Checked, KeyRing, Request, WaysFile},
    types::Secret,
};
use clatra_format_ref as reference;
use data_encoding::HEXLOWER;
use proptest::{prelude::*, sample::Index};
use reference::change_set::PublicKeys;
use serde_json::Value;
use sha2::{Digest, Sha256};

struct Sample {
    kind: &'static str,
    label: &'static str,
    storage_id: [u8; 16],
    ring: KeyRing,
    signer: reference::identity::Identity,
    stem: String,
    fields: Vec<Cbor>,
}

fn encode(value: &Cbor) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

fn array_of(bytes: &[u8]) -> Vec<Cbor> {
    let value: Cbor = ciborium::from_reader(bytes).unwrap();
    value.into_array().unwrap()
}

static SAMPLES: LazyLock<Vec<Sample>> = LazyLock::new(|| {
    let hex = |v: &Value| HEXLOWER.decode(v.as_str()?.as_bytes()).ok();
    let mut all = Vec::new();
    for (kind, label, signer, file) in [
        (
            "config",
            "clatra/v1/sign-config",
            "signer_identity",
            "change",
        ),
        ("ways", "clatra/v1/sign-ways", "identity", "ways_file"),
        ("request", "clatra/v1/sign-request", "identity", "request"),
    ] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1");
        let text = fs::read(dir.join(format!("{kind}.json"))).unwrap();
        let vectors: Vec<Value> = serde_json::from_slice(&text).unwrap();
        for v in &vectors {
            let Some(bytes) = hex(&v["expected"][file]) else {
                continue;
            };
            // Large ones take long and have the same form.
            if bytes.len() > 40_000 {
                continue;
            }
            let seed: [u8; 96] = hex(&v["inputs"][signer]).unwrap().try_into().unwrap();
            let mut fields = array_of(&bytes);
            fields.pop();
            if kind == "config" {
                // So that the damage gets into it.
                let body = array_of(fields[3].as_bytes().unwrap());
                fields[3] = Cbor::Tag(1, Box::new(Cbor::Array(body)));
            }
            let name = v["expected"]["file_name"].as_str().unwrap();
            all.push(Sample {
                kind,
                label,
                storage_id: hex(&v["inputs"]["vault_id"]).unwrap().try_into().unwrap(),
                ring: KeyRing::of([&Identity::from_seed(&Secret::from_bytes(seed))]),
                signer: reference::identity::Identity::from_seed(
                    &reference::types::Secret::from_bytes(seed),
                ),
                stem: name.split('.').next().unwrap().into(),
                fields,
            });
        }
    }
    all
});

/// Every value in it but the outermost, as the way to it.
fn places(value: &Cbor, at: &mut Vec<usize>, all: &mut Vec<Vec<usize>>) {
    let list = match value {
        Cbor::Array(list) => list,
        Cbor::Tag(1, inner) => return places(inner, at, all),
        _ => return,
    };
    for (i, one) in list.iter().enumerate() {
        at.push(i);
        all.push(at.clone());
        places(one, at, all);
        at.pop();
    }
}

fn list_of(value: &mut Cbor) -> &mut Vec<Cbor> {
    match value {
        Cbor::Array(list) => list,
        Cbor::Tag(1, inner) => list_of(inner),
        _ => unreachable!("the way goes through lists"),
    }
}

fn damage(whole: &mut Cbor, place: &Index, how: u8, other: &Index, byte: u8) {
    let mut all = Vec::new();
    places(whole, &mut Vec::new(), &mut all);
    let way = &all[place.index(all.len())];
    let (last, way) = way.split_last().unwrap();
    let list = way
        .iter()
        .fold(list_of(whole), |list, i| list_of(&mut list[*i]));
    let sibling = other.index(list.len());
    match how {
        0 => drop(list.remove(*last)),
        1 => list.insert(sibling, list[*last].clone()),
        2 => list.swap(*last, sibling),
        3 => list[*last] = Cbor::Null,
        4 => list[*last] = u64::from(byte % 6).into(),
        5 => list[*last] = Cbor::Bool(byte.is_multiple_of(2)),
        6 => list[*last] = Cbor::Array(vec![]),
        7 => list[*last] = Cbor::Bytes(vec![byte; usize::from(byte)]),
        _ => match &mut list[*last] {
            Cbor::Bytes(bytes) if !bytes.is_empty() => {
                let at = other.index(bytes.len());
                match how {
                    8 => bytes[at] ^= 1 << (byte % 8),
                    9 => bytes.truncate(at),
                    _ => bytes.insert(at, byte),
                }
            }
            Cbor::Integer(n) => {
                let n = i128::from(*n) + if how == 8 { 1 } else { -1 };
                // One is the greatest there is.
                if let Ok(n) = n.try_into() {
                    list[*last] = Cbor::Integer(n);
                }
            }
            Cbor::Text(text) => match how {
                8 => text.clear(),
                9 => *text = "\u{e9}".repeat(usize::from(byte)),
                _ => text.push('\u{0}'),
            },
            other => *other = Cbor::Text("x".into()),
        },
    }
}

/// Writes it out and signs it. The body of a change is a string of bytes.
fn signed(sample: &Sample, whole: Cbor) -> Vec<u8> {
    let mut fields = whole.into_array().unwrap();
    for field in &mut fields {
        if let Cbor::Tag(1, body) = field {
            *field = Cbor::Bytes(encode(body));
        }
    }
    let message = encode(&Cbor::Array(fields.clone()));
    let signature = sample.signer.signing.sign(sample.label, &message);
    fields.push(Cbor::Bytes(signature));
    encode(&Cbor::Array(fields))
}

fn core(sample: &Sample, bytes: &[u8]) -> Result<(), FormatError> {
    let hash = Sha256::digest(bytes).into();
    let Sample {
        storage_id, ring, ..
    } = sample;
    match sample.kind {
        "config" => {
            let buffer = [&[0; ChangeFile::ROOM_IN_FRONT][..], bytes].concat();
            let mut file = ChangeFile::read(buffer, &hash, storage_id)?;
            match file.check(ring)? {
                Checked::Change(_) => Ok(()),
                Checked::Newer(change) => Err(FormatError::UnknownVersion(change.version)),
            }
        }
        "ways" => WaysFile::read(bytes, &hash, storage_id, ring).map(drop),
        _ => Request::read(bytes, storage_id, &sample.stem).map(drop),
    }
}

fn by_reference(sample: &Sample, bytes: &[u8]) -> Result<(), reference::types::FormatError> {
    let stem = HEXLOWER.encode(&Sha256::digest(bytes));
    let id = &sample.storage_id;
    let here = [PublicKeys::of(&sample.signer)];
    match sample.kind {
        "config" => reference::change_set::read_change(bytes, &stem, id, &here).map(drop),
        "ways" => reference::ways::read_ways(bytes, &stem, id, &here).map(drop),
        _ => reference::invitation_request::read_invitation_request(bytes, &sample.stem, id)
            .map(drop),
    }
}

#[test]
fn nothing_is_wrong_with_them_before() {
    let mut kinds = BTreeSet::new();
    for sample in &*SAMPLES {
        let bytes = signed(sample, Cbor::Array(sample.fields.clone()));
        assert_eq!(core(sample, &bytes), Ok(()));
        assert_eq!(by_reference(sample, &bytes), Ok(()));
        kinds.insert(sample.kind);
    }
    assert_eq!(kinds.len(), 3);
}

#[test]
fn both_say_the_same_of_what_is_signed_again() {
    let cases = 1500;
    let one = (any::<Index>(), 0u8..11, any::<Index>(), any::<u8>());
    let input = (any::<Index>(), prop::collection::vec(one, 1..3));
    let config = ProptestConfig {
        cases,
        failure_persistence: None,
        max_shrink_iters: 200,
        ..ProptestConfig::default()
    };
    proptest!(config, |((which, damages) in input)| {
        let sample = &SAMPLES[which.index(SAMPLES.len())];
        let mut whole = Cbor::Array(sample.fields.clone());
        for (place, how, other, byte) in &damages {
            if list_of(&mut whole).is_empty() {
                break;
            }
            damage(&mut whole, place, *how, other, *byte);
        }
        let bytes = signed(sample, whole);
        let (ours, theirs) = (core(sample, &bytes), by_reference(sample, &bytes));
        let (a, b) = (format!("{ours:?}"), format!("{theirs:?}"));
        prop_assert_eq!(&a, &b, "{} {:?}", sample.kind, &damages);
    });
}
