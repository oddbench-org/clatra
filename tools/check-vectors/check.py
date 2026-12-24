#!/usr/bin/env python3
"""Checks all test vectors without the code of this repository: calculates every case again from its inputs and
compares every field.

    check.py [directory of the vectors]     check them
    check.py --known [directory]            write known.json again, after cases were added or changed on purpose

It fails, with the name of the case, if anything differs, and also if there is a file, a case, a field or an
operation that it does not know. What it cannot calculate it names at the end.

ML-DSA signatures are checked, not made again, because the package only makes other ones. And some wrong bytes have
no effect on the result: those behind the fault of a file that must be refused, or the bits that X25519 ignores. So
`known.json` has a digest of the inputs of each case, which is compared after everything else; the cases of `sets`
have one of their own. It also has the names of all cases, so none can disappear.
"""

import hashlib
import json
import sys
import time
from pathlib import Path

import forms
import rules
from forms import BLOCK, encode, identity, normalized, root_key, seal, sha256, unseal

HERE = Path(__file__).resolve().parent
KNOWN = HERE / "known.json"
WORDS = HERE.parents[1] / "crates/format-ref/src/words/english.txt"
# The English word list of BIP-39, as published
WORDS_HASH = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


class Wrong(Exception):
    pass


def need(holds, what):
    if not holds:
        raise Wrong(what)


def unhex(text):
    need(isinstance(text, str), "not hex")
    try:
        data = bytes.fromhex(text)
    except ValueError:
        raise Wrong(f"not hex: {text[:40]}") from None
    need(data.hex() == text, f"hex in another form: {text[:40]}")
    return data


def fields(value, names, optional=""):
    """The values under these names. Anything else in there is unknown and must not pass."""
    need(isinstance(value, dict), "not an object")
    names, optional = names.split(), optional.split()
    for name in names:
        need(name in value, f"{name} is missing")
    for name in value:
        need(name in names + optional, f"{name}: this check does not know it")
    return [value.get(name) for name in names + optional]


def same(got, expected, where="expected"):
    got = got.hex() if isinstance(got, bytes) else got
    if isinstance(got, dict) and isinstance(expected, dict):
        for name in sorted(got.keys() | expected.keys()):
            need(name in got, f"{where}.{name}: this check does not know it")
            need(name in expected, f"{where}.{name} is missing")
            same(got[name], expected[name], f"{where}.{name}")
    elif isinstance(got, list) and isinstance(expected, list):
        need(len(got) == len(expected), f"{where}: {len(expected)} elements, calculated {len(got)}")
        for i, pair in enumerate(zip(got, expected)):
            same(*pair, f"{where}[{i}]")
    else:
        # In Python True is 1; in JSON it is not.
        need(
            type(got) is type(expected) and got == expected,
            f"{where} is {str(expected)[:40]}, calculated {str(got)[:40]}",
        )


def split(data, *lengths):
    """Random bytes in the order in which they are used up; all of them"""
    out = []
    for n in lengths:
        out.append(data[:n])
        data = data[n:]
    need(not data and len(out[-1]) == lengths[-1], "randomness: another length")
    return out


def signed_file(signer, label, unsigned, data):
    """`(message, file)`, with the signature that stands at the end of `data` if it is right"""
    message, signature = encode(unsigned), unhex(data)[-forms.SIGNATURE :]
    need(forms.signature_valid(signer.signing_key, label, message, signature), "the signature is not right")
    return label.encode() + message, encode([*unsigned, signature])


class Check:
    def __init__(self, directory):
        self.directory, self.wrong, self.not_calculated, self.cases = directory, [], [], {}
        need(hashlib.sha256(WORDS.read_bytes()).hexdigest() == WORDS_HASH, f"{WORDS} is not the list of BIP-39")
        self.words, self.known = WORDS.read_text().split(), json.loads(KNOWN.read_text())

    def run(self):
        """All cases of all files. Whatever goes wrong inside a case belongs to that case."""
        found = {str(p.relative_to(self.directory)) for p in self.directory.rglob("*") if p.is_file()} - {"README.md"}
        for name in sorted(found ^ {f"{f}.json" for f in FILES}):
            self.wrong.append(
                f"{name}: " + ("this check does not know the file" if name in found else "the file is missing")
            )
        for file in FILES:
            if f"{file}.json" in found:
                try:
                    self.cases[file] = load(self.directory / f"{file}.json")
                except (Wrong, ValueError) as why:
                    self.wrong.append(f"{file}: {why}")
        for file, cases in self.cases.items():
            for name in sorted(self.known[file].keys() - {c["name"] for c in cases}):
                self.wrong.append(f"{file}: {name}: the case is missing")
            for case in cases:
                why = self.what_is_wrong(file, case)
                if why:
                    self.wrong.append(f"{file}: {case['name']}: {why}")
        return not self.wrong

    def what_is_wrong(self, file, case):
        names, name = self.known[file], case["name"]
        try:
            need(name in names, "this check does not know the case")
            FILES[file](self, name, case["inputs"], case["expected"])
            need(names[name] == digest(file, case), "the inputs are not those in known.json")
        except Wrong as why:
            return str(why)
        except Exception as why:  # a wrong byte can break anything
            return f"{type(why).__name__}: {why}"
        return None

    # v1

    def blocks(self, name, inputs, expected):
        file_id, key, index, plain, nonce, suite = fields(inputs, "file_id file_key index plaintext randomness suite")
        need(suite == 2 and len(unhex(plain)) <= BLOCK, "suite or length")
        sealed = seal(unhex(key), unhex(file_id) + index.to_bytes(8, "big"), unhex(plain), unhex(nonce))
        same({"sealed": sealed, "leaf_hash": sha256(b"\0" + sealed)}, expected)

    def keys_before(self, name, inputs, expected):
        if "epoch" in inputs:
            epoch, root, vault_id = fields(inputs, "epoch root vault_id")
            keys = {
                k: forms.epoch_key(k.replace("_", "-"), unhex(vault_id), unhex(root), epoch)
                for k in ("config_mac", "epoch_chain")
            }
            return same(keys, expected)
        aad, kek, key, nonce, suite = fields(inputs, "aad kek key randomness suite")
        need(suite == 2, "suite")
        same({"wrapped": seal(unhex(kek), unhex(aad), unhex(key), unhex(nonce))}, expected)

    def names(self, name, inputs, expected):
        name_key, text, parent, root, vault_id, only_read = fields(
            inputs, "name_key name_utf8 parent_dir_id root vault_id", "only_read"
        )
        key, parent, text = unhex(name_key), unhex(parent), normalized(unhex(text).decode())
        need(key == root_key("name_key", unhex(vault_id), unhex(root)), "name_key is not that of the root")
        need(only_read in (None, True), "only_read")
        need(
            forms.name_allowed(text, making=True) != bool(only_read) and forms.name_allowed(text, making=False),
            "only_read or not",
        )
        encrypted = forms.encrypt_name(key, parent, text)
        need(forms.decrypt_name(key, parent, encrypted) == text.encode(), "does not open")
        shortened = forms.name_on_disk(encrypted)
        same(
            {"encrypted": encrypted, "normalized": text, "shortened": None if shortened == encrypted else shortened},
            expected,
        )

    def header(self, name, inputs, expected):
        if "length" in inputs:
            return same({"padded": forms.padded_length(*fields(inputs, "length"))}, expected)
        if "kind" not in inputs:
            return same({"merkle_root": forms.merkle_root(list(map(unhex, *fields(inputs, "leaves"))))}, expected)
        (
            change,
            encrypted,
            file_id,
            file_key,
            kind,
            leaves,
            meta,
            parent,
            plain_len,
            randomness,
            root,
            signer,
            suite,
            vault_id,
            version,
        ) = fields(
            inputs,
            "change encrypted_name file_id file_key kind leaves meta parent_dir_id plain_len randomness root"
            " signer_identity suite vault_id version",
        )
        signer, vault_id, file_id, file_key = identity(unhex(signer)), unhex(vault_id), unhex(file_id), unhex(file_key)
        key_nonce, meta_nonce = split(unhex(randomness), 24, 24)
        if kind == 1:
            size, mtime = fields(meta, "size mtime_ms")
            data = size.to_bytes(8, "big") + mtime.to_bytes(8, "big", signed=True)
            need(plain_len in (size, forms.padded_length(size)), "plain_len")
        elif kind == 2:
            dir_id, mtime = fields(meta, "dir_id mtime_ms")
            data = unhex(dir_id) + mtime.to_bytes(8, "big", signed=True)
        else:
            target, mtime = fields(meta, "target_utf8 mtime_ms")
            data = mtime.to_bytes(8, "big", signed=True) + unhex(target)
        file_wrap, leaves = root_key("file_wrap", vault_id, unhex(root)), list(map(unhex, leaves))
        wrapped = seal(file_wrap, b"clatra/v1/file-key" + file_id, file_key, key_nonce)
        sealed = seal(file_key, b"clatra/v1/file-meta" + file_id + bytes([kind]), data, meta_nonce)
        name_hash = sha256(encrypted.encode())
        header = encode(
            [
                suite,
                kind,
                unhex(change),
                file_id,
                unhex(parent),
                name_hash,
                version,
                plain_len,
                sealed,
                wrapped,
                forms.merkle_root(leaves),
                signer.id,
            ]
        )
        signature = unhex(expected["signature"])
        long_name = encrypted.encode() if forms.name_on_disk(encrypted) != encrypted else None
        file = encode([header, signature, long_name, b"".join(leaves)])
        entry = forms.Entry(file)
        need(
            not entry.faults and entry.signed_by(signer.signing_key, vault_id),
            f"does not read: {entry.faults or 'signature'}",
        )
        same(
            {
                "file": file,
                "file_wrap": file_wrap,
                "header": header,
                "header_hash": sha256(header),
                "signature": signature,
                "signer": signer.id,
                "verifying_key": signer.signing_key,
            },
            expected,
        )

    def fingerprints(self, person):
        return forms.fingerprint(person.signing_key, person.kem.public, self.words)

    def slots(self, name, inputs, expected):
        if "root" not in inputs:
            person = identity(unhex(*fields(inputs, "identity")))
            text, link, words = self.fingerprints(person)
            keys = {"kem_public": person.kem.public, "verifying_key": person.signing_key}
            return same({**keys, "fingerprint": text, "link": link, "words": words}, expected)
        seeds, randomness, root, suite, cost, password, key_file, recovery_key = fields(
            inputs, "identity randomness root suite", "argon2 password_utf8 keyfile recovery_key"
        )
        need(suite == 2, "suite")
        kind = 1 if password is not None else 2 if recovery_key is not None else 3 if key_file is not None else 4
        person, randomness = identity(unhex(seeds)), unhex(randomness)
        nonce, for_root = split(randomness, 0 if kind == 4 else 24, 88)
        wrapped = forms.wrap_root(person.kem.public, unhex(root), for_root)
        slot = [kind, wrapped["kem_ct"], wrapped["wrapped_root"]]
        if kind != 4:
            key, cost = self.way_key(kind, password, cost, recovery_key, key_file)
            slot += [seal(key["kek"], forms.SLOT_LABELS[kind].encode(), person.seeds, nonce), *cost]
        faults = forms.Faults()
        forms.slot_faults(slot, faults)
        need(not faults, f"does not read: {faults}")
        same({"slot": encode(slot)}, expected)

    def way_key(self, kind, password, cost, recovery_key, key_file):
        """The values in between, and the fields for the cost of a password"""
        need(
            (password is not None) == (kind == 1) == (cost is not None) and (recovery_key is not None) == (kind == 2),
            "other inputs than this kind has",
        )
        m_kib, t, p, salt = fields(cost, "m_kib t p salt") if cost else (0, 0, 0, "")
        values = {"password": password, "recovery_key": recovery_key, "key_file": key_file}
        values = {k: unhex(v) for k, v in values.items() if v is not None}
        cost = [m_kib, t, p, unhex(salt)] if kind == 1 else []
        return forms.way_key(kind, cost=(unhex(salt), m_kib, t, p), **values), cost

    def config_before(self, name, inputs, expected):
        randomness, root, signer, suite, previous = fields(inputs, "randomness root signer_identity suite", "previous")
        signer, root, given = identity(unhex(signer)), unhex(root), forms.Config(unhex(expected["config"]))
        need(not given.faults, f"does not read: {given.faults}")
        if previous is None:
            for_root, vault_id, name_key, name_nonce = split(unhex(randomness), 88, 16, 64, 24)
            epoch, seq, hash_before, roots = 0, 0, None, []
            threshold, padding = given.threshold, given.padding
            self.not_calculated.append(
                f"v1/config: {name}: the threshold for names and the padding, in no input, so taken from the result"
            )
        else:
            before = forms.Config(unhex(previous))
            need(before.signature_good(signer.signing_key) and before.mac_good(root), "previous is not right")
            new_root, for_root, root_nonce, name_nonce = split(unhex(randomness), 32, 88, 24, 24)
            vault_id, name_key, epoch, seq, hash_before = (
                before.vault_id,
                before.open_name_key(root),
                before.epoch + 1,
                before.seq + 1,
                before.hash(),
            )
            chain, aad = (
                forms.epoch_key("epoch-chain", vault_id, new_root, epoch),
                b"clatra/v1/prev-root" + vault_id + before.epoch.to_bytes(4, "big"),
            )
            roots, root = [*before.roots, seal(chain, aad, root, root_nonce)], new_root
            threshold, padding = before.threshold, before.padding
        wrapped = forms.wrap_root(signer.kem.public, root, for_root)
        member = [signer.signing_key, signer.kem.public, [[4, wrapped["kem_ct"], wrapped["wrapped_root"]]]]
        chain = forms.epoch_key("epoch-chain", vault_id, root, epoch)
        sealed_key = seal(chain, b"clatra/v1/name-key" + vault_id, name_key, name_nonce)
        unsigned = [
            1,
            vault_id,
            suite,
            epoch,
            seq,
            hash_before,
            threshold,
            padding,
            [member],
            roots,
            sealed_key,
            signer.id,
        ]
        need(given.message() == encode(unsigned), "the fields are others")
        need(
            given.signature_good(signer.signing_key) and given.mac_good(root),
            "the signature or the authentication code is not right",
        )
        same({"config": encode([*unsigned, given.signature, given.mac]), "hash": given.hash(), "root": root}, expected)

    def request_before(self, name, inputs, expected):
        created, seeds, vault_id, shown = fields(inputs, "created_ms identity vault_id", "name_utf8")
        person, vault_id = identity(unhex(seeds)), unhex(vault_id)
        shown = None if shown is None else unhex(shown).decode()
        unsigned = [1, vault_id, person.signing_key, person.kem.public, created, shown]
        _, file = signed_file(person, "clatra/v1/sign-request", unsigned, expected["request"])
        self.same_request(person, vault_id, file, False, {}, expected)

    def same_request(self, person, vault_id, file, with_ways, more, expected):
        file_name = person.id.hex()[:32] + ".clq"
        read = forms.Request(file, file_name, vault_id, with_ways)
        need(not read.faults, f"does not read: {read.faults}")
        _, link, words = self.fingerprints(person)
        same(
            {"request": file, "file_name": file_name, "member_id": person.id, "link": link, "words": words, **more},
            expected,
        )

    def invalid_before(self, name, inputs, expected):
        operation = inputs.get("operation")
        if operation == "decode_config":
            _, data = fields(inputs, "operation config")
            read = forms.Config(unhex(data))
        elif operation == "decode_entry":
            _, data = fields(inputs, "operation file")
            read = forms.Entry(unhex(data))
        elif operation == "decode_request":
            _, data, file_name, vault_id = fields(inputs, "operation request file_name vault_id")
            read = forms.Request(unhex(data), file_name, unhex(vault_id), with_ways=False)
            # These are not signed anew after the change, so the first fault counts.
            return self.one_fault(read, expected, more_than_one=True)
        elif operation == "encrypt_name":
            _, text, key, parent = fields(inputs, "operation name_utf8 name_key parent_dir_id")
            need(len(unhex(key)) == 64 and len(unhex(parent)) == 16, "length of a key")
            need(not forms.name_allowed(normalized(unhex(text).decode()), making=True), "the name is allowed")
            return same({"error": "InvalidName"}, expected)
        elif operation == "open_entry":
            _, config, root, dir_id, disk_name, file = fields(inputs, "operation config root dir_id disk_name file")
            return same(
                {
                    "error": entry_refused(
                        forms.Config(unhex(config)), unhex(root), unhex(dir_id), disk_name, forms.Entry(unhex(file))
                    )
                },
                expected,
            )
        elif operation == "verify_successor":
            _, before, after = fields(inputs, "operation previous next")
            return same({"error": successor_refused(forms.Config(unhex(before)), forms.Config(unhex(after)))}, expected)
        else:
            raise Wrong(f"this check does not know the operation {operation}")
        self.one_fault(read, expected)

    def one_fault(self, read, expected, more_than_one=False):
        """The file is refused for one reason, and for this one. Otherwise the vector does not show what it says."""
        words = [word for word, _ in read.faults] or [read.outcome]
        need(words[0] is not None, "nothing is wrong with it")
        need(more_than_one or len(words) == 1, f"more than one fault: {read.faults}")
        same({"error": words[0]}, expected)

    # next

    def keys(self, name, inputs, expected):
        root, vault_id = fields(inputs, "root vault_id")
        out = {k: root_key(k, unhex(vault_id), unhex(root)) for k in forms.ROOT_KEYS}
        info = {k: b"clatra/v1/" + label.encode() for k, (label, _) in forms.ROOT_KEYS.items()}
        same({**out, "info": info, "prk": forms.extract(unhex(vault_id), unhex(root))}, expected)

    def xwing(self, name, inputs, expected):
        seed, public_key, randomness, kem_ct = fields(inputs, "", "seed public_key randomness kem_ct")
        if set(inputs) == {"public_key"}:
            need(
                len(unhex(public_key)) == forms.KEM_KEY and not forms.kem_key_good(unhex(public_key)), "the key is good"
            )
            return same({"error": "Malformed"}, expected)
        need(
            set(inputs) in ({"seed", "randomness"}, {"public_key", "randomness"}, {"seed", "kem_ct"}),
            "this check does not know such inputs",
        )
        out = {}
        if seed is not None:
            key = forms.KemKey(unhex(seed))
            public_key = key.public.hex()
            out = {"d_z": key.d_z, "sk_x": key.sk_x, "public_key": key.public}
        if randomness is not None:
            out |= forms.encapsulate(unhex(public_key), unhex(randomness))
        else:
            out["kem_ct"] = unhex(kem_ct)
        if seed is not None:
            opened = key.decapsulate(out["kem_ct"])
            need(all(out.get(k, v) == v for k, v in opened.items()), "decapsulation gives something else")
            out |= opened
        same(out, expected)

    def ed25519(self, name, inputs, expected):
        message, key, signature = map(unhex, fields(inputs, "message public_key signature"))
        if not forms.usable_point(key):
            return same({"key": "bad"}, expected)
        same(
            {"key": "good", "signature": "valid" if forms.ed25519_valid(key, message, signature) else "invalid"},
            expected,
        )

    def config(self, name, inputs, expected):
        known, older, padding, people, randomness, signer, to, vault_id = fields(
            inputs, "known older padding people randomness signer_identity to vault_id"
        )
        signer, vault_id = identity(unhex(signer)), unhex(vault_id)
        older = sorted(tuple(map(unhex, fields(o, "change root"))) for o in older)
        lengths = [32] + [24] * bool(older) + [88] * len(to)
        root, *rest = split(unhex(randomness), *lengths)
        check, older_list, out = root_key("check", vault_id, root), b"".join(o for o, _ in older), {"root": root}
        out |= dict.fromkeys(("older_roots", "sealed", "sealed_aad", "sealed_plain"))
        if older:
            out["older_roots"], out["sealed_plain"] = (
                root_key("older_roots", vault_id, root),
                b"".join(r for _, r in older),
            )
            out["sealed_aad"] = b"clatra/v1/older-roots" + vault_id + older_list
            out["sealed"] = seal(out["older_roots"], out["sealed_aad"], out["sealed_plain"], rest.pop(0))
        out["wraps"], persons = [], []
        for (id_, kem_key, seeds), random in zip(
            sorted((fields(t, "id kem_public", "identity") for t in to), key=lambda t: t[0]), rest
        ):
            wrapped = forms.wrap_root(unhex(kem_key), root, random)
            out["wraps"].append(
                {"id": unhex(id_), **{k: wrapped[k] for k in ("kem_ct", "shared", "context", "kek", "wrapped_root")}}
            )
            if seeds is not None:
                persons.append(identity(unhex(seeds)))
                need(
                    (persons[-1].id.hex(), persons[-1].kem.public.hex()) == (id_, kem_key),
                    "identity in to is somebody else",
                )
        entries = []
        for entry in people:
            files, kem_key, mark, role, signing_key = fields(entry, "files kem_public mark role verifying_key")
            files = None if files is None else b"".join(sorted(map(unhex, files)))
            entries.append(
                (
                    forms.identifier(unhex(signing_key), unhex(kem_key)),
                    [unhex(signing_key), unhex(kem_key), role, files, mark],
                )
            )
        entries.sort()
        wraps = [[w["id"], w["kem_ct"], w["wrapped_root"]] for w in out["wraps"]]
        body = encode(
            [
                [e for _, e in entries],
                b"".join(sorted(map(unhex, known))),
                [check, older_list, out["sealed"], wraps],
                padding,
            ]
        )
        out["message"], file = signed_file(
            signer, "clatra/v1/sign-config", [1, vault_id, signer.id, body], expected["change"]
        )
        out |= {"change": file, "check": check, "hash": sha256(file), "file_name": sha256(file).hex() + ".clc"}
        out |= {"signer": signer.id, "people": [i for i, _ in entries]}
        read = forms.Change(file, out["file_name"], vault_id, {signer.id: signer.signing_key})
        need(not read.faults, f"does not read: {read.faults}")
        for person in persons:
            need(
                read.open_root(person, vault_id) == root and read.open_older(root, vault_id) == dict(older),
                "does not open",
            )
        same(out, expected)

    def ways(self, name, inputs, expected):
        if "files" in inputs:
            return self.ways_in_use(inputs, expected)
        seeds, vault_id, only_read, recovery_key, randomness, replaces, ways = fields(
            inputs, "identity vault_id", "only_read recovery_key randomness replaces ways"
        )
        person, vault_id = identity(unhex(seeds)), unhex(vault_id)
        if only_read is None:
            need(None not in (randomness, replaces, ways) and recovery_key is None, "inputs are missing")
            nonces = split(unhex(randomness), 0, *[24 for w in ways if w["kind"] <= 3])[1:]
            made, out = [], {"ways": []}
            for way in ways:
                kind, plain, cost, password, key, key_file = fields(
                    way, "kind", "fields argon2 password_utf8 recovery_key key_file"
                )
                inside = {}
                if kind > 3:
                    need(set(way) == {"kind", "fields"}, "other inputs than this kind has")
                    plain = unhex(plain)
                else:
                    need(plain is None, "other inputs than this kind has")
                    inside, cost = self.way_key(kind, password, cost, key, key_file)
                    inside["wrapped_identity"] = seal(
                        inside["kek"], forms.SLOT_LABELS[kind].encode(), person.seeds, nonces.pop(0)
                    )
                    plain = encode([inside["wrapped_identity"], *cost])
                made.append([kind, plain])
                out["ways"].append({"fields": plain, **inside})
            unsigned = [1, vault_id, person.id, b"".join(sorted(map(unhex, replaces))), made]
            out["message"], file = signed_file(person, "clatra/v1/sign-ways", unsigned, expected["ways_file"])
        else:
            need(
                only_read is True and randomness is replaces is ways is None,
                "other inputs than a case has that is only read",
            )
            file = unhex(expected["ways_file"])
        out_name = sha256(file).hex() + ".clw"
        read = forms.Ways(file, out_name, vault_id, {person.id: person.signing_key})
        need(not read.faults and read.outcome is None, f"does not read: {read.faults}")
        tried = read.tried(vault_id)
        if only_read:
            out = {"replaces_count": len(read.replaces), "ways": [{"kind": k, "fields": f} for k, f in read.ways]}
            if recovery_key is not None:
                kek = forms.way_key(2, recovery_key=unhex(recovery_key))["kek"]
                for way, may in zip(out["ways"], tried):
                    way["opens"] = (
                        may
                        and way["kind"] == 2
                        and unseal(kek, forms.SLOT_LABELS[2].encode(), forms.way_fields(2, way["fields"])[0])
                        == person.seeds
                    )
            elif any(tried):
                self.not_calculated.append(
                    f"next/ways: {name}: Argon2id at the highest cost, which takes 4 GiB of memory; the file is read"
                )
        for way, may in zip(out["ways"], tried):
            way["tried"] = may
        same({**out, "ways_file": file, "file_name": out_name, "hash": sha256(file), "member_id": person.id}, expected)

    def ways_in_use(self, inputs, expected):
        files, seeds, member, vault_id = fields(inputs, "files identities member_id vault_id")
        vault_id, member, keys, valid = unhex(vault_id), unhex(member), {}, []
        for person in map(identity, map(unhex, seeds)):
            keys[person.id] = person.signing_key
        need(member in keys, "nobody gives the keys of the member")
        for file_name, file in (fields(f, "ways_file file_name")[::-1] for f in files):
            read = forms.Ways(unhex(file), file_name, vault_id, keys)
            need({word for word, _ in read.faults} <= {"BadSignature"}, f"does not read: {read.faults}")
            if not read.faults and read.member == member:
                valid.append(read)
        replaced = {h for v in valid for h in v.replaces}
        same({"in_use": sorted(v.hash.hex() for v in valid if v.hash not in replaced)}, expected)

    def request(self, name, inputs, expected):
        created, seeds, shown, vault_id, ways = fields(inputs, "created_ms identity name_utf8 vault_id ways_file")
        person, vault_id = identity(unhex(seeds)), unhex(vault_id)
        shown, ways = None if shown is None else unhex(shown).decode(), None if ways is None else unhex(ways)
        unsigned = [1, vault_id, person.signing_key, person.kem.public, created, shown, ways]
        message, file = signed_file(person, "clatra/v1/sign-request", unsigned, expected["request"])
        self.same_request(
            person, vault_id, file, True, {"message": message, "fingerprint": self.fingerprints(person)[0]}, expected
        )

    def invalid(self, name, inputs, expected):
        operation, file_name, vault_id = inputs.get("operation"), inputs.get("file_name"), unhex(inputs.get("vault_id"))
        keys = {}
        if "signer_identity" in inputs:
            signer = identity(unhex(inputs["signer_identity"]))
            keys = {signer.id: signer.signing_key}
        if operation == "decode_change":
            fields(
                inputs,
                "operation file_name vault_id " + ("zeros" if "zeros" in inputs else "change"),
                "signer_identity",
            )
            data = bytes(inputs["zeros"]) if "zeros" in inputs else unhex(inputs["change"])
            # The two cases that `README.md` names: an entry of the Owner with another role has neither padding
            # nor mark 1.
            several = name in (
                "decode-change-owner-with-role-0-in-a-later-change",
                "decode-change-owner-with-role-3-in-a-later-change",
            )
            self.one_fault(forms.Change(data, file_name, vault_id, keys), expected, several)
        elif operation == "decode_ways":
            fields(inputs, "operation file_name vault_id ways_file", "signer_identity")
            self.one_fault(forms.Ways(unhex(inputs["ways_file"]), file_name, vault_id, keys), expected)
        elif operation == "decode_request":
            fields(inputs, "operation file_name vault_id request")
            self.one_fault(forms.Request(unhex(inputs["request"]), file_name, vault_id), expected)
        elif operation == "open_change":
            _, _, _, data, seeds, older, _ = fields(
                inputs, "operation file_name vault_id change identity older signer_identity"
            )
            read, person = forms.Change(unhex(data), file_name, vault_id, keys), identity(unhex(seeds))
            need(not read.faults, f"does not read: {read.faults}")
            need(person.id in read.wraps, "nothing is wrapped for this person")
            checks = dict(fields(o, "change check") for o in older)
            need([unhex(h) for h in checks] == read.older, "older is not that of the change")
            root = read.open_root(person, vault_id)
            if root is None:
                return same({"root": "AuthFailed", "older": None}, expected)
            roots, out = read.open_older(root, vault_id), []
            for h, check in checks.items():
                if not roots:
                    out.append("AuthFailed")
                elif check is None:
                    out.append("unchecked")
                else:
                    fits = root_key("check", vault_id, roots[unhex(h)]) == unhex(check)
                    out.append(roots[unhex(h)] if fits else "AuthFailed")
            same({"root": root, "older": out}, expected)
        else:
            raise Wrong(f"this check does not know the operation {operation}")

    def sets(self, name, inputs, expected):
        owner, given, given_files, other = fields(inputs, "owner changes files other_order")
        changes, for_digest = [], []
        for change in given:
            h, signer, people, known, older, to, broken, opens = fields(
                change, "hash signer people known older to", "broken_for sealed_opens"
            )
            need(opens in (None, False) and broken != [], "written where it says nothing")
            entries = {}
            for entry in people:
                who, role, files, mark = fields(entry, "who role", "files mark")
                need(mark in (None, 1) and who not in entries, "mark 0, or one person twice")
                entries[who] = rules.Entry(role, None if files is None else frozenset(files), mark or 0)
            for numbers in (list(entries), known, older, to, broken or [], *(e.files or [] for e in entries.values())):
                need(all(type(n) is int for n in numbers), "not a number")
            for numbers in (list(entries), known, older, to, broken or [], *(e.get("files", []) for e in people)):
                need(numbers == sorted(set(numbers)), "a list that is not in order")
            need(well_formed(owner, signer, entries, known, older, to), "the change is not well-formed")
            sealed = opens is None
            changes.append(
                rules.Change(
                    h,
                    signer,
                    entries,
                    frozenset(known),
                    frozenset(older),
                    frozenset(to),
                    frozenset(broken or []),
                    sealed,
                )
            )
            for_people = [[e["who"], e["role"], e.get("files"), e.get("mark", 0)] for e in people]
            for_digest.append([h, signer, for_people, known, older, to, broken or [], sealed])
        files = [rules.File(*fields(f, "hash signer root")) for f in given_files]
        orders = fields(other, "changes files")
        result = self.in_both_orders(owner, changes, files, orders)
        if name.startswith("gone-on-"):
            result["next_changes"] = rules.State(owner, changes, files).next_changes()
        if name.startswith("listed-"):
            state = rules.State(owner, changes, files)
            result |= {"next_files": state.next_files(), "next_files_without": state.next_files_without()}
        whole = encode([name, owner, for_digest, [list(f) for f in files], *orders])
        same({**result, "digest": sha256(whole)}, expected)

    def in_both_orders(self, owner, changes, files, orders):
        for order, given in zip(orders, (changes, files)):
            need(sorted(order) == list(range(len(given))), "other_order is no order")
        result = rules.State(owner, changes, files).result()
        other = rules.State(owner, [changes[k] for k in orders[0]], [files[k] for k in orders[1]]).result()
        same(other, plain(result), "in the other order")
        return result

    def signed_sets(self, name, inputs, expected):
        """The same from real files. What opens is tried, not read from the inputs."""
        given, given_files, seeds, other, vault_id = fields(inputs, "changes files identities other_order vault_id")
        vault_id, persons = unhex(vault_id), {}
        for person in map(identity, map(unhex, seeds)):
            persons[person.id] = person
        data = [(unhex(c), n) for c, n in (fields(g, "change file_name") for g in given)]
        keys = {i: e[0] for d, n in data for i, e in forms.Change(d, n, vault_id, {}).entries.items()}
        need(set(persons) == set(keys), "identities are not those of the people")
        read = [forms.Change(d, n, vault_id, keys) for d, n in data]
        roots, changes = {}, []
        for change in read:
            need(not change.faults and change.outcome is None, f"a change does not read: {change.faults}")
            strangers = set(change.wraps) - set(persons)
            need(all(i[:16] == vault_id for i in strangers), "a wrapping for somebody whose identity is not given")
            opened = {i: change.open_root(persons[i], vault_id) for i in set(change.wraps) - strangers}
            found = {root for root in opened.values() if root}
            need(len(found) == 1, "nobody can open a change")
            roots[change.hash] = found.pop()
        for change in read:
            older = change.open_older(roots[change.hash], vault_id)
            need(
                older is not None and all(roots[h] == root for h, root in older.items()),
                "older roots are not those of the changes",
            )
            people = {
                i: rules.Entry(role, None if files is None else frozenset(files), mark)
                for i, (_, _, role, files, mark) in change.entries.items()
            }
            changes.append(
                rules.Change(
                    change.hash,
                    change.signer,
                    people,
                    frozenset(change.known),
                    frozenset(change.older),
                    frozenset(change.wraps),
                    frozenset(),
                    True,
                )
            )
        files = []
        for entry in map(forms.Entry, map(unhex, given_files)):
            need(
                not entry.faults and entry.signer in keys and entry.signed_by(keys[entry.signer], vault_id),
                "a file does not read",
            )
            key = entry.open_key(root_key("file_wrap", vault_id, roots[entry.root]))
            need(key and entry.open_meta(key), "a file does not open")
            files.append(rules.File(sha256(entry.header), entry.signer, entry.root))
        owner = next(i for i in persons if i[:16] == vault_id)
        result = self.in_both_orders(owner, changes, files, fields(other, "changes files"))
        same({**result, "roots": [{"change": h, "root": roots[h]} for h in sorted(roots)]}, expected)


def plain(value):
    """As it stands in JSON"""
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    return [plain(v) for v in value] if isinstance(value, list) else value.hex() if isinstance(value, bytes) else value


def well_formed(owner, signer, entries, known, older, to):
    """The conditions for a body, for numbers, and at least one wrapping"""
    for person, (role, files, mark) in entries.items():
        if (role == 4) != (person == owner) or not 0 <= role <= 4 or (files is None) != (role >= 2):
            return False
        if mark and role not in (2, 3) or signer != owner and (role > 2 or mark):
            return False
    marks = sum(e.mark for e in entries.values())
    return (owner not in entries or marks == 1) and not set(known) & set(older) and bool(to)


def entry_refused(config, root, directory, disk_name, entry):
    """Why an entry that is well-formed does not belong at its place in `v1`; the order is that of the specification"""
    need(not config.faults and not entry.faults, f"does not read: {config.faults or entry.faults}")
    need(
        config.signature_good(config.members[config.signer][0]) and config.mac_good(root),
        "the configuration is not right",
    )
    if entry.signer not in config.members:
        return "NotAMember"
    if not entry.signed_by(config.members[entry.signer][0], config.vault_id):
        return "BadSignature"
    epoch = int.from_bytes(entry.root, "big")
    if epoch > config.epoch:
        return "EpochRollback"
    long_name = entry.long_name and entry.long_name.decode()
    encrypted = long_name or disk_name
    if entry.parent != directory or sha256(encrypted.encode()) != entry.name_hash:
        return "AuthFailed"
    if forms.name_on_disk(encrypted) != disk_name or bool(long_name) != (disk_name != encrypted):
        return "AuthFailed"
    name_key = config.open_name_key(root)
    for e in range(config.epoch, epoch, -1):
        chain = forms.epoch_key("epoch-chain", config.vault_id, root, e)
        root = unseal(chain, b"clatra/v1/prev-root" + config.vault_id + (e - 1).to_bytes(4, "big"), config.roots[e - 1])
    file_key = entry.open_key(root_key("file_wrap", config.vault_id, root))
    name = forms.decrypt_name(name_key, directory, encrypted)
    if not file_key or name is None:
        return "AuthFailed"
    if normalized(name.decode()) != name.decode() or not forms.name_allowed(name.decode(), making=False):
        return "InvalidName"
    meta = entry.open_meta(file_key)
    if meta is None:
        return "AuthFailed"
    if entry.kind == 3 and b"\0" in meta[8:]:
        return "InvalidName"
    if entry.kind == 2 and meta[:16] == config.vault_id:
        return "Malformed"
    size = int.from_bytes(meta[:8], "big")
    if entry.kind == 1 and entry.plain_len not in (size, forms.padded_length(size)):
        return "Malformed"
    raise Wrong("nothing is wrong with it")


def successor_refused(before, after):
    need(not before.faults and not after.faults, f"does not read: {before.faults or after.faults}")
    need(before.signature_good(before.members[before.signer][0]), "previous is not right")
    if after.signer not in before.members or after.signer not in after.members:
        return "NotAMember"
    if not after.signature_good(after.members[after.signer][0]):
        return "BadSignature"
    if after.previous != before.hash():
        return "Fork"
    settings = [(c.vault_id, c.threshold, c.padding) for c in (before, after)]
    need(settings[0] != settings[1] or after.seq != before.seq + 1, "nothing is wrong with it")
    return "InvalidSuccessor"


FILES = {
    "v1/blocks": Check.blocks,
    "v1/config": Check.config_before,
    "v1/header": Check.header,
    "v1/invalid": Check.invalid_before,
    "v1/keys": Check.keys_before,
    "v1/names": Check.names,
    "v1/request": Check.request_before,
    "v1/slots": Check.slots,
    "next/config": Check.config,
    "next/ed25519": Check.ed25519,
    "next/invalid": Check.invalid,
    "next/keys": Check.keys,
    "next/request": Check.request,
    "next/sets": Check.sets,
    "next/signed-sets": Check.signed_sets,
    "next/ways": Check.ways,
    "next/xwing": Check.xwing,
}


def load(path):
    def once(pairs):
        need(len({k for k, _ in pairs}) == len(pairs), f"a field twice: {[k for k, _ in pairs]}")
        return dict(pairs)

    cases = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=once)
    need(isinstance(cases, list) and cases, "no cases")
    for case in cases:
        fields(case, "name inputs expected")
        need(
            isinstance(case["inputs"], dict) and isinstance(case["expected"], dict),
            f"{case['name']}: not of the form of a case",
        )
    names = [c["name"] for c in cases]
    need(len(set(names)) == len(names), "two cases with one name")
    return cases


def digest(file, case):
    if file == "next/sets":
        return None
    return hashlib.sha256(json.dumps(case["inputs"], sort_keys=True).encode()).hexdigest()[:16]


def write_known(directory):
    known = {f: {c["name"]: digest(f, c) for c in load(directory / f"{f}.json")} for f in FILES}
    KNOWN.write_text(json.dumps(known, indent=0) + "\n")


def main(arguments):
    known = arguments[:1] == ["--known"]
    arguments = arguments[known:]
    if len(arguments) > 1 or arguments and arguments[0].startswith("-"):
        sys.exit(__doc__)
    directory = Path(arguments[0]) if arguments else HERE.parents[1] / "vectors"
    if known:
        return write_known(directory)
    start, check = time.monotonic(), Check(directory)
    good = check.run()
    for file, cases in check.cases.items():
        print(f"{file}: {len(cases)} cases")
    for what in check.not_calculated:
        print(f"not calculated: {what}")
    for what in check.wrong:
        print(f"WRONG {what}")
    print(f"{sum(map(len, check.cases.values()))} cases, {len(check.wrong)} wrong, {time.monotonic() - start:.1f} s")
    sys.exit(not good)


if __name__ == "__main__":
    main(sys.argv[1:])
