# Test vectors

Fixed inputs and the bytes that must come out of them, for anybody who writes a program for format version 1 of Clatra. They are in `v1`.

Every file is a JSON array of cases `{name, inputs, expected}`. All together are about 9 MB, 4 MB of it `invalid`, 1.6 MB `config`, 1 MB `sets` and 0.7 MB `signed-sets`.

## What holds for all files

- Bytes are lower-case hex. A field that ends in `_utf8` holds the bytes of a text, because the text itself may not be in a normal form.
- An identity (`identity`, `signer_identity`, `identities`) is the 96 bytes of the three seeds: ML-DSA, Ed25519, X-Wing. Signatures are deterministic, so files come out byte for byte.
- `randomness` is what a program would draw at random, in the order in which it is used up. A nonce is 24 bytes and an X-Wing encapsulation 64 (32 for ML-KEM-768, then the X25519 key). The order is given below; all of it is used.
- `message` is the whole input of the signature, so it **begins with the label**, for example `clatra/v1/sign-config`. Do not put the label in front again.
- `hash` is the SHA-256 of the whole file.
- `only_read: true` marks a case that a program reads but does not make.
- `error` is the word of the reference for why something is refused. Another program needs to refuse it, not to use the same word.

| `error` | Meaning |
| --- | --- |
| `TooLarge`, `Truncated`, `Malformed` | The length or the form is wrong, or the name of a `.clc` or `.clw` file is not its `hash` |
| `UnknownVersion(n)`, `UnknownSuite(n)` | A version or suite that version 1 does not have. For a higher version of a `.clw` or `.clq` file the fields after the version do not matter |
| `AuthFailed` | The storage is another one, the name of any other file does not fit what is in it, or something does not decrypt |
| `UnknownSigner` | Nothing here gives the public keys of the signer |
| `UnknownRoot` | The change that brought the root is not here, or this device cannot open the root |
| `BadSignature` | The signature is not right |
| `NotAMember` | The signer has no right to sign this, or an entry does not count |
| `InvalidName` | A name that no entry may have |
| `WeakKdfParams`, `ExcessiveKdfParams` | The cost of Argon2id is outside the limits |

## `keys`, `xwing`, `ed25519`

`keys` has the keys derived from a root, with `prk` and each `info` in between, and one wrapped key, where `randomness` is the nonce. `xwing` has every value inside an encapsulation; a case without `seed` only encapsulates, and one with `error` has a public key that must be refused. `ed25519` says for a public key whether it is `good` and, only if it is, whether the signature is `valid`.

## `blocks`, `header`, `entries`, `names`

- `blocks`: one encrypted block and its leaf hash. `randomness` is the nonce.
- `header`: `leaves` to `merkle_root`; `length` to `padded`; and whole entries, where `randomness` is the nonce of the file key, then the nonce of the metadata. `change` is what the field `root` of the header names, `root` the root key that this change brought.
- `entries`: header files that a member reads at their place. The inputs are those of `open_entry` in `invalid`, `expected` has the name, `plain_len` and the metadata. The size of the file is 100 and its Padmé length 104; either is right as `plain_len`, in a storage with padding and in one without, because the setting can change when another first change arrives. The header names the second change, but the name is encrypted under the root of the first.
- `names`: names of entries. `shortened` is the name on disk if the encrypted one is too long, otherwise `null`.

## `config`: changes (`.clc`)

- `signer_identity` signs. `people` are the entries, `known` the hashes in the body, `older` the changes whose roots are in this one, `to` those who get a wrapping. `identity` in `to` is there if the case can also be opened as this person.
- `randomness`: the root (32); the nonce of `sealed`, only if `older` is not empty; then encapsulation and nonce of each wrapping, in the order of the identifiers.
- `expected.older_roots` is the key for `sealed`. It, `sealed_aad`, `sealed_plain` and `sealed` are `null` if `older` is empty. In `wraps`, `context` is `H(kem_ct) || H(pk)`. `people` are the identifiers in order.

## `ways`: ways to sign in (`.clw`)

- `randomness`: one nonce for each way of kind 1 to 3, in the order of `ways`. Ways of another kind are taken over as they are and **take no random bytes**.
- `expected.ways` is in the order of the file. `tried` says whether a program tries this way. It is `false` for an unknown kind, for `fields` of the wrong form, for a cost outside the limits, and for a password or a key file of the Owner. The file is valid all the same.
- With `only_read`, `expected.ways` has only `kind`, `fields` and `tried`, and `replaces_count` is the number of hashes in `replaces`. If there is a `recovery_key`, every way also has `opens`: whether the key opens it. In `recovery-key-opens-another-identity` the key decrypts both ways, but the first one holds the identity of somebody else than `member_id`. Such a way counts as **not opened**: it has `tried: true` and `opens: false`, and the program goes on to the next one. `highest-cost` is there to be read: running it takes 4 GiB of memory.
- The case `fingerprint` has the public keys of an `identity` and the three forms of the fingerprint.
- The cases `in-use-…` have several files of one member. `in_use` are the hashes of those that no other valid one replaces, **sorted**, whatever the order of `files`. `identities` are the people whose keys are known.

## `request`: invitation requests (`.clq`)

Nothing in it is random. `name_utf8` and `ways_file` are `null` if the request has none.

## `invalid`: what must be refused

- `operation` says what is tried: `decode_change`, `decode_ways`, `decode_request`, `decode_entry`, `open_entry`, `open_change` or `encrypt_name`. Each file has one fault: where the fault is another one, the name fits the bytes and the signature is right for them. In `decode_entry` a fault can make the signature wrong too; only the first one is named, and that shows without keys. Only `decode-change-owner-with-role-0-in-a-later-change` and `decode-change-owner-with-role-3-in-a-later-change` break the rule about the entry of the Owner in more than one way.
- `signer_identity` stands for **keys known from another change**: whoever reads knows the public keys of this person. Without it nobody's keys are known, except those in the file itself.
- `zeros: n` stands in place of `change` for a file of `n` zero bytes.
- `open_entry` reads the header file `file`, found as `disk_name` (without extension) in the directory `dir_id`, on the device of `identity`. `changes` are all changes that are here. They are in order, and each comes after those that give the keys of its signer. The roots have to be opened with the keys of `identity`. Two cases have two faults, to show which one comes first. In `open-entry-root-not-here-and-other-directory` a reader says that the entry is newer than what is here, not that it is in the wrong place. In `open-entry-first-root-not-for-this-device-and-other-directory` it is the place: only the root for the name is unknown, and that is needed later.
- `open_change` has changes that are in order for everybody who only reads them; what is wrong shows only when `identity` opens them. `older[].check` is the `check` of that older change, or `null` if the change is not here. There is no `error`. `expected.root` is the root or `AuthFailed`. `expected.older` is `null` if the root did not open, otherwise it has one result for each older change: its root, `AuthFailed` if it does not open or does not fit `check`, or `unchecked` if there is no `check` to compare with. One that does not fit does not spoil the others.

## `sets`: what holds in a set of changes

The rules without bytes and keys. A person, the hash of a change and the hash of a header are numbers, each counted for itself. A hash is its number as 32 bytes, the most significant first, so the smallest hash is the smallest number. No result depends on the order of persons. A program that needs identifiers for them can put the number into the first 16 bytes, so that only the Owner has those of `vault_id`.

`inputs`:

- `changes`, in the order in which they arrive: `hash`, `signer`, `known`, `older`, and `to`, those who get a wrapping. `people` are the entries: `who`, `role`, `files` with roles 0 and 1, and `mark` only if it is 1.
- `broken_for` in a change: whose wrapping does not open. `sealed_opens: false`: the older roots in it open for nobody. Without these two everything opens.
- `files`: `hash` of the header, `signer`, and `root`, the change that it names.
- `other_order`: positions, counted from 0, in `changes` and in `files`. The same result has to come out if they arrive in this order.

All changes are well-formed. A program calculates by itself which of them are here (step 4 of "Checks when reading"). A hash of a change or a header that is only named stands for one that has not arrived.

`expected`:

- `here`; `counts`, the changes that count; `files`, the files that count; `kept`; `marked`, who has mark 1.
- `missing` in the sense of R2: the `change`, and which `changes` and `files` name it.
- `holders`: who has the root of each change that is here, as far as others can tell.
- `people`: everybody who signs a change that is here, or has an entry or a wrapping in one, or signs a file, also with role 0. `opens` are the changes whose roots a device of this person can open; R1 and R4 start from it. Members also have `root_to_write` by R1, or `null`, and `makes_a_root`: whether their device has to make a new root by R4. While something is missing no device writes anything; these two say what holds once the person has gone on without it.
- `unheard`: what people are asked about because a lowering did not know it, for each `by`, a former Admin or one who is an Admin again, and each `who`, somebody else about whom they had decided something. `role` is what `by` wanted and `now` the role of today. If `role` is lower it is a removal, otherwise an addition. `changes` are their last words: those that neither another change by them nor one that counts answers. Only a removal has `files`, those of the change that confirms it: the hashes that go into `files` for `who` now and that all lists in `changes` have in common. If `now` is 2, these are only headers that are here. If `unheard` is empty, nothing is asked.
- `next_changes`, only in `gone-on-…`: what the next change by each Admin and the Owner says that it knows (R3), if they have gone on without what is missing and take nothing back. `older` are the changes whose roots it hands on, `known` the others.
- `next_files`, only in `listed-…`: for everybody who has an entry or signs a file, except the Owner, what goes into `files` of a change that gives them a role below 2 now.
- `next_files_without`, only in `listed-…`: the same if the change takes back everything by one Admin. There is an entry for each `by` with a change that counts, except the Owner, and for each `who` about whom such a change by them has an entry. What is taken back does not count for the list then, but is still here.
- `digest`: SHA-256 over the CBOR array `[name, owner, changes, files, order of changes, order of files]`, only to notice a slip in what has no effect on the rest. A change is `[hash, signer, people, known, older, to, broken_for, sealed_opens]`, an entry `[who, role, files or null, mark]`, a file `[hash, signer, root]`. A list of numbers is an array here.

The cases:

- A name that begins with a number belongs to one of twelve stories. In them 1 is the Owner and 2 the Owner's identity for every day; 3, 4 and 5 are Admins, 6, 7 and 8 Editors, 9 is a Viewer; 10 and 11 come later. A story can have several states. The twelfth is about marks: bodies that break the conditions for them are in `invalid`.
- `extra-…` has what is rare or missing in the others.
- `gone-on-…` are about roots of somebody who knew more: a device goes on without a change that another one names, makes a change of its own, and then that reaches the others.
- `unheard-…` are about what the lowering of an Admin did not know.
- `listed-…` are about whose files stay valid, and which hashes stay in a list although their header is not here.
- `random-…` are 328 of 6000 sets that were made at random: some grew change by change, others make no sense at all. They were chosen so that every branch of the rules is taken in at least five sets. Their `inputs` are not made again: the program that writes this file takes them from it.

## `signed-sets`: some of the sets as files

- `changes` with `file_name`, and `files`, whole header files (`.clh`) without content. `identities` are all people. The order and `other_order` are as in `sets`.
- `expected` is that of `sets` with identifiers and hashes, and without `digest`. `roots` has the root that each change brings, so `opens` can be compared with what really opens. There are fewer people and files than in the case of the same name in `sets`, and another change can have the smallest hash.
- `wrapping-for-an-identifier-like-the-owner` is only here. A change has a wrapping for an identifier that begins with `vault_id` and is not the Owner's. It is in no entry, so it has role 0, and nobody has keys for it: it is missing in `identities`, and its `opens` cannot be tried.

## Order of lists

Lists in `inputs` are sorted already as the file needs them: `people` and `to` by identifier, `known`, `files`, `older` and `replaces` by hash. Only the two cases `inputs-not-in-order`, in `config` and `ways`, have them in another order, so that a program that forgets to sort is noticed. The order of `ways` is that of the file and is never changed.

## Making them again

```
cargo run -p clatra-format-ref --bin emit-vectors -- vectors/v1
```

The tests of `clatra-format-ref` fail if a file differs from what this writes.

## Checking them without this code

`tools/check-vectors` is a second program, in Python, that calculates every case again from its inputs. It is written from the specification and shares no code with this repository. It needs Python 3.12 or later and three packages, which `requirements.txt` pins:

```
python3 -m venv /tmp/check-vectors
/tmp/check-vectors/bin/pip install --require-hashes --only-binary :all: -r tools/check-vectors/requirements.txt
/tmp/check-vectors/bin/python tools/check-vectors/check.py
```

It names the case in which anything differs, and fails as well for a file, a case or a field that it does not know. After new or changed cases, `check.py --known` writes `known.json` again: the names of all cases, and a digest of the inputs of each. The digest is for bytes that have no effect on the result, for example those behind the fault of a file that must be refused.

What it does not calculate, and names in its output: `highest-cost`, which it only reads. ML-DSA signatures it checks but cannot make again.
