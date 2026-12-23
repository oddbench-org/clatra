# Test vectors

Fixed inputs and the bytes that must come out of them, for anybody who writes a program for format version 1 of Clatra. `v1` is what a storage uses now. `next` is for the new form of who has access, which will replace what `config`, `slots` and `request` in `v1` show; no storage has it yet.

Every file is a JSON array of cases `{name, inputs, expected}`.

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
| `UnknownVersion(n)`, `UnknownSuite(n)` | A version or suite that this form does not have. For a higher version of a `.clw` or `.clq` file the fields after the version do not matter |
| `AuthFailed` | The storage is another one, the name of any other file does not fit what is in it, or something does not decrypt |
| `UnknownSigner` | Nothing here gives the public keys of the signer |
| `BadSignature` | The signature is not right |
| `NotAMember` | The signer has no right to sign this |
| `InvalidName` | A name that no entry may have |
| `WeakKdfParams`, `ExcessiveKdfParams` | The cost of Argon2id is outside the limits |
| `EpochRollback`, `Fork`, `InvalidSuccessor` | The configuration does not follow the one before (`v1` only) |

## `v1`

| File | Cases |
| --- | --- |
| `blocks` | One encrypted block and its leaf hash. `randomness`: the nonce. |
| `config` | A configuration that is created, and the one after it with a new root. `randomness` when created: encapsulation and nonce of the slot, `vault_id` (16), the key for names (64), its nonce; for the next: the new root (32), encapsulation and nonce of the slot, the nonce of the old root, the nonce of the key for names. |
| `header` | `leaves` to `merkle_root`; `length` to `padded`; and whole entries, where `randomness` is the nonce of the file key, then the nonce of the metadata. |
| `keys` | Keys derived from a root, and one wrapped key. |
| `names` | Names of entries. `shortened` is the name on disk if the encrypted one is too long, otherwise `null`. |
| `request` | Requests without ways to sign in. Without a name `name_utf8` is missing. |
| `slots` | One slot of each kind. `randomness`: the nonce of the identity, if the slot has one, then encapsulation and nonce of the root. The case `fingerprint` has the public keys and the three forms of the fingerprint. |
| `invalid` | What must be refused. `operation` says what is tried: `decode_config`, `decode_entry`, `decode_request`, `encrypt_name`, `open_entry` or `verify_successor` (`next` after `previous`). |

## `next`

### `keys`, `xwing`, `ed25519`

`keys` has the keys derived from a root, with `prk` and each `info` in between. `xwing` has every value inside an encapsulation; a case without `seed` only encapsulates, and one with `error` has a public key that must be refused. `ed25519` says for a public key whether it is `good` and, only if it is, whether the signature is `valid`.

### `config`: changes (`.clc`)

- `signer_identity` signs. `people` are the entries, `known` the hashes in the body, `older` the changes whose roots are in this one, `to` those who get a wrapping. `identity` in `to` is there if the case can also be opened as this person.
- `randomness`: the root (32); the nonce of `sealed`, only if `older` is not empty; then encapsulation and nonce of each wrapping, in the order of the identifiers.
- `expected.older_roots` is the key for `sealed`. It, `sealed_aad`, `sealed_plain` and `sealed` are `null` if `older` is empty. In `wraps`, `context` is `H(kem_ct) || H(pk)`. `people` are the identifiers in order.

### `ways`: ways to sign in (`.clw`)

- `randomness`: one nonce for each way of kind 1 to 3, in the order of `ways`. Ways of another kind are taken over as they are and **take no random bytes**.
- `expected.ways` is in the order of the file. `tried` says whether a program tries this way. It is `false` for an unknown kind, for `fields` of the wrong form, for a cost outside the limits, and for a password or a key file of the Owner. The file is valid all the same.
- With `only_read`, `expected.ways` has only `kind`, `fields` and `tried`, and `replaces_count` is the number of hashes in `replaces`. If there is a `recovery_key`, every way also has `opens`: whether the key opens it. In `recovery-key-opens-another-identity` the key decrypts both ways, but the first one holds the identity of somebody else than `member_id`. Such a way counts as **not opened**: it has `tried: true` and `opens: false`, and the program goes on to the next one. `highest-cost` is there to be read: running it takes 4 GiB of memory.
- The cases `in-use-…` have several files of one member. `in_use` are the hashes of those that no other valid one replaces, **sorted**, whatever the order of `files`. `identities` are the people whose keys are known.

### `request`: invitation requests (`.clq`)

Nothing in it is random. `name_utf8` and `ways_file` are `null` if the request has none.

### `invalid`: what must be refused

- `operation` is `decode_change`, `decode_ways`, `decode_request` or `open_change`. Each file has one fault: where the fault is another one, the name fits the bytes and the signature is right for them. Only `decode-change-owner-with-role-0-in-a-later-change` and `decode-change-owner-with-role-3-in-a-later-change` break the rule about the entry of the Owner in more than one way.
- `signer_identity` stands for **keys known from another change**: whoever reads knows the public keys of this person. Without it nobody's keys are known, except those in the file itself.
- `zeros: n` stands in place of `change` for a file of `n` zero bytes.
- `open_change` has changes that are in order for everybody who only reads them; what is wrong shows only when `identity` opens them. `older[].check` is the `check` of that older change, or `null` if the change is not here. There is no `error`. `expected.root` is the root or `AuthFailed`. `expected.older` is `null` if the root did not open, otherwise it has one result for each older change: its root, `AuthFailed` if it does not open or does not fit `check`, or `unchecked` if there is no `check` to compare with. One that does not fit does not spoil the others.

## Order of lists

Lists in `inputs` are sorted already as the file needs them: `people` and `to` by identifier, `known`, `files`, `older` and `replaces` by hash. Only the two cases `inputs-not-in-order`, in `config` and `ways`, have them in another order, so that a program that forgets to sort is noticed. The order of `ways` is that of the file and is never changed.

## Making them again

```
cargo run -p clatra-format-ref --bin emit-vectors vectors/v1 vectors/next
```

The tests of `clatra-format-ref` fail if a file differs from what this writes.
