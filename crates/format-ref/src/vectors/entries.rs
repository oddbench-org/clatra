//! Header files that must be refused, for their form or for the place and the
//! storage where they were found.

use ciborium::Value as Cbor;

use super::{
    access::{People, Person, Story, Told, entry},
    *,
};
use crate::{
    aead::sealed_len,
    change_set::{Draft, EDITOR, OWNER, PublicKeys, file_hash, make_change_with, read_change},
    device::Device,
    entry::{meta_aad, open_entry},
    header::LABEL_SIGN_FILE,
};

pub(super) fn refused(story: &Story) -> Vec<Value> {
    let mut out = malformed();
    out.extend(not_in_place(story));
    out
}

/// Files with one fault that shows without keys.
fn malformed() -> Vec<Value> {
    let vault_id = *b"\x76\x90\x03\x85\xd6\xa2\x04\xe0\xe7\xe2\x5e\x68\x15\x51\xd2\x0b";
    let signer = Identity::from_seed(&Secret::from_bytes(fixed("identity")));
    let header = FileHeader {
        kind: EntryKind::File,
        root: [0; 32],
        file_id: [1; 16],
        parent_dir_id: vault_id,
        enc_name_hash: [2; 32],
        version: 1,
        plain_len: 1,
        meta_enc: vec![0; sealed_len(16)],
        wrapped_file_key: vec![0; sealed_len(32)],
        merkle_root: merkle_root(&[leaf_hash(b"0")]),
        signer: signer.id(),
    };
    let entry = EntryFile {
        signature: sign_header(&header, &vault_id, &signer.signing),
        header,
        long_name: None,
        leaves: vec![leaf_hash(b"0")],
    };
    type Change<'a> = (&'a str, &'a dyn Fn(&mut EntryFile));
    let changes: [Change; 8] = [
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
    let mut files: Vec<(&str, Vec<u8>)> = changes
        .into_iter()
        .map(|(name, change)| {
            let mut bad = entry.clone();
            change(&mut bad);
            (name, bad.encode())
        })
        .collect();
    // The header is the first field of the file, after the start of its array
    // and the length of the header; the suite follows the start of its own.
    for (name, suite) in [("suite-1", 1), ("unknown-suite", 3)] {
        let mut bytes = entry.encode();
        assert_eq!(bytes[5], 2, "the suite of the header");
        bytes[5] = suite;
        files.push((name, bytes));
    }

    // From here on only the form of the header is wrong: the signature is one
    // over the bytes that are there.
    let header: Cbor = ciborium::from_reader(&entry.header.encode()[..]).expect("just encoded");
    let fields = header.into_array().expect("headers are arrays");
    let with = |change: &dyn Fn(&mut Vec<Cbor>)| {
        let mut fields = fields.clone();
        change(&mut fields);
        cbor::encode(fields)
    };
    let root = |len: usize| with(&|f| f[2] = cbor::bytes(&vec![7; len]));
    let headers = [
        ("root-of-31-bytes", root(31)),
        ("root-of-33-bytes", root(33)),
        ("header-missing-field", with(&|f| drop(f.pop()))),
        ("header-extra-field", with(&|f| f.push(Cbor::Null))),
    ];
    for (name, header) in headers {
        let message = [&vault_id[..], &header].concat();
        let file = cbor::encode(vec![
            cbor::bytes(&header),
            cbor::bytes(&signer.signing.sign(LABEL_SIGN_FILE, &message)),
            Cbor::Null,
            cbor::bytes(&entry.leaves.concat()),
        ]);
        files.push((name, file));
    }

    let refused = |(name, file): (&str, Vec<u8>)| {
        let error = EntryFile::decode(&file).expect_err(name);
        vector(
            format!("decode-entry-{name}"),
            json!({ "operation": "decode_entry", "file": hex(&file) }),
            json!({ "error": format!("{error:?}") }),
        )
    };
    files.into_iter().map(refused).collect()
}

/// A change with the root that it brings.
struct Brought {
    file: Vec<u8>,
    hash: [u8; 32],
    root: [u8; 32],
}

impl Brought {
    fn told(told: &Told) -> Brought {
        Brought {
            file: told.file.clone(),
            hash: told.change.hash,
            root: told.root,
        }
    }
}

/// The smallest storage, and a second change that brings a new root.
fn small_storage(p: &People) -> [Brought; 2] {
    let make = |name: &str, people: Vec<_>, before: Option<&Brought>| {
        let mut rng = Recorder::new(&format!("small storage {name}"));
        let draft = Draft {
            vault_id: p.vault_id,
            padding: before.is_none().then_some(true),
            people,
            known: vec![],
            older: (before.iter())
                .map(|b| (b.hash, Secret::from_bytes(b.root)))
                .collect(),
            to: [&p.owner, &p.daily]
                .map(|who| (who.id, who.keys.kem.clone()))
                .to_vec(),
        };
        let made = make_change_with(draft, &p.owner.identity, &mut |b| rng.fill(b));
        let (file, root) = made.expect(name);
        Brought {
            hash: file_hash(&file),
            file,
            root: *root.expose(),
        }
    };
    let people = vec![entry(&p.owner, OWNER, 0), entry(&p.daily, EDITOR, 1)];
    let first = make("first", people, None);
    let second = make("second", vec![], Some(&first));
    [first, second]
}

/// Well-formed entries that do not belong where they were found.
fn not_in_place(story: &Story) -> Vec<Value> {
    let p = &story.people;
    let me = &p.daily;
    let vault_id = p.vault_id;
    let small = small_storage(p);
    let mut rng = Recorder::new("invalid in place");
    let file_id = [1; 16];
    let file_key = Secret::from_bytes(fixed("file key"));
    let keys_of = |brought: &Brought| RootKeys::of(&Secret::from_bytes(brought.root), &vault_id);
    let name_key = keys_of(&small[0]).name_key;
    let encrypt = |name: &str| encrypt_name(&name_key, &vault_id, name).expect("valid name");
    let (short, long) = (encrypt("short"), encrypt(&"long name ".repeat(12)));
    let hashed = shorten(&long).expect("above the threshold");

    let mut seal = |aad_kind: EntryKind, plain: &[u8]| {
        let aad = meta_aad(&file_id, aad_kind);
        seal_with(&file_key, &aad, plain, &mut |b| rng.fill(b))
    };
    let good_link = seal(EntryKind::Symlink, &[&[0; 8][..], b"target"].concat());
    let null_link = seal(EntryKind::Symlink, &[&[0; 8][..], b"a\0b"].concat());
    let other_kind = seal(EntryKind::Directory, &[7; 24]);
    let root_dir = seal(EntryKind::Directory, &[&vault_id[..], &[0; 8]].concat());
    let sized_file = seal(
        EntryKind::File,
        &[&1u64.to_be_bytes()[..], &[0; 8]].concat(),
    );
    let mut wrap = |brought: &Brought| {
        wrap_file_key_with(&keys_of(brought), &file_id, &file_key, &mut |b| rng.fill(b))
    };
    let wrapped = wrap(&small[1]);
    // This device knows it too, but the header does not name it.
    let wrapped_earlier = wrap(&small[0]);
    let header = FileHeader {
        kind: EntryKind::Symlink,
        root: small[1].hash,
        file_id,
        parent_dir_id: vault_id,
        enc_name_hash: Sha256::digest(&short).into(),
        version: 1,
        plain_len: 0,
        meta_enc: good_link,
        wrapped_file_key: wrapped,
        merkle_root: merkle_root(&[]),
        signer: me.id,
    };
    let sign_as = |who: &Person, header: FileHeader, long_name: Option<&String>| EntryFile {
        signature: sign_header(&header, &vault_id, &who.identity.signing),
        header,
        long_name: long_name.cloned(),
        leaves: vec![],
    };
    let sign = |header: FileHeader, long_name: Option<&String>| sign_as(me, header, long_name);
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
    let seal_any = |name: &str| seal_name(&name_key, &vault_id, name);
    let (decomposed, slash) = (seal_any("e\u{301}"), seal_any("a/b"));
    let unknown = seal_any("e\u{301}\u{ffff}");
    let too_long = seal_any(&"n".repeat(1025));
    let directory = changed(&|h| {
        h.kind = EntryKind::Directory;
        h.meta_enc = root_dir.clone();
    });
    let stranger = Person::new("stranger");
    let by_a_stranger = sign_as(
        &stranger,
        FileHeader {
            signer: stranger.id,
            ..header.clone()
        },
        None,
    );

    let here = vault_id;
    let both: Vec<_> = small.iter().collect();
    open(p, &both, &here, &short, &good).expect("valid before the changes");
    let long_entry = sign(long_header.clone(), Some(&long));
    open(p, &both, &here, &hashed, &long_entry).expect("valid long name");
    let cases = [
        ("other-storage", here, &short, other_storage),
        ("unknown-signer", here, &short, by_a_stranger),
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
        ("long-name-on-disk", here, &long, long_entry),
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
        ("root-as-child", here, &short, directory),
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
    let mut out: Vec<Value> = cases
        .iter()
        .map(|(name, dir, disk_name, e)| refusal(p, name, &both, dir, disk_name, e))
        .collect();

    // What counts, and which roots this device has.
    let first = &both[..1];
    out.push(refusal(p, "root-not-here", first, &here, &short, &good));
    // The place is wrong as well, but that comes later.
    let name = "root-not-here-and-other-directory";
    out.push(refusal(p, name, first, &[0; 16], &short, &good));
    let told = [
        &story.first,
        &story.adding,
        &story.removing,
        &story.only_known,
    ]
    .map(Brought::told);
    let first_names = keys_of(&told[0]).name_key;
    let short = encrypt_name(&first_names, &vault_id, "short").expect("valid name");
    let mut by = |who: &Person, under: &Brought| {
        let header = FileHeader {
            root: under.hash,
            enc_name_hash: Sha256::digest(&short).into(),
            wrapped_file_key: wrap(under),
            signer: who.id,
            ..header.clone()
        };
        sign_as(who, header, None)
    };
    for (name, changes, entry) in [
        ("by-a-viewer", 1, by(&p.viewer, &told[0])),
        ("by-a-former-member", 3, by(&p.editor, &told[1])),
        ("root-not-for-this-device", 4, by(&p.admin, &told[3])),
    ] {
        let changes: Vec<_> = told[..changes].iter().collect();
        out.push(refusal(p, name, &changes, &here, &short, &entry));
    }
    out
}

/// Reads the entry on the device of the Owner's identity for every day.
fn open(
    p: &People,
    changes: &[&Brought],
    dir: &[u8; 16],
    disk_name: &str,
    entry: &EntryFile,
) -> Result<(), crate::FormatError> {
    let mut keys: Vec<PublicKeys> = Vec::new();
    let mut read = Vec::new();
    for Brought { file, hash, .. } in changes {
        let change = read_change(file, &hex(hash), &p.vault_id, &keys).expect("in order");
        keys.extend(change.body.people.iter().map(|entry| entry.keys.clone()));
        read.push(change);
    }
    let device = Device {
        vault_id: p.vault_id,
        changes: read,
        me: Identity::from_seed(&Secret::from_bytes(p.daily.seed)),
    };
    open_entry(&device, dir, disk_name, &entry.encode()).map(drop)
}

fn refusal(
    p: &People,
    name: &str,
    changes: &[&Brought],
    dir: &[u8; 16],
    disk_name: &str,
    entry: &EntryFile,
) -> Value {
    let error = open(p, changes, dir, disk_name, entry).expect_err(name);
    let changes: Vec<_> = (changes.iter())
        .map(|c| json!({ "file_name": format!("{}.clc", hex(&c.hash)), "change": hex(&c.file) }))
        .collect();
    vector(
        format!("open-entry-{name}"),
        json!({
            "operation": "open_entry", "vault_id": hex(&p.vault_id), "changes": changes,
            "identity": hex(&p.daily.seed), "dir_id": hex(dir), "disk_name": disk_name,
            "file": hex(&entry.encode()),
        }),
        json!({ "error": format!("{error:?}") }),
    )
}
