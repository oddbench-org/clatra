"""The bytes of format version 1: keys, ciphers, signatures and the forms of files.

Written from the specification, without the code of this repository. What the packages do not offer is done here by
hand: XChaCha20, strict Ed25519, and the encapsulation of ML-KEM-768 with chosen random bytes.

A reader here does not stop at the first fault. It notes all that it finds, so a vector that is to show one fault
can be told from one that has another as well.
"""

import base64
import functools
import hashlib
import hmac
import struct
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESSIV, ChaCha20Poly1305

MIB = 1024 * 1024
MAX_CHANGE, MAX_WAYS, MAX_REQUEST, MAX_REQUEST_BEFORE = 64 * MIB, 65536, 32768, 8192
SIGNATURE, SIGNING_KEY, KEM_KEY, KEM_CT = 3373, 1984, 1216, 1120
BLOCK = 65536


def sha256(data):
    return hashlib.sha256(data).digest()


# Keys and ciphers


def extract(salt, ikm):
    return hmac.new(salt or bytes(64), ikm, hashlib.sha512).digest()


def expand(prk, info, length):
    out = block = b""
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([len(out) // 64 + 1]), hashlib.sha512).digest()
        out += block
    return out[:length]


def kdf(salt, ikm, label, context=b"", length=32):
    return expand(extract(salt, ikm), label.encode() + context, length)


def hchacha20(key, nonce):
    mask = 0xFFFFFFFF
    s = list(struct.unpack("<16I", b"expand 32-byte k" + key + nonce))

    def quarter(a, b, c, d):
        for x, y, z, turn in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & mask
            v = s[z] ^ s[x]
            s[z] = (v << turn | v >> (32 - turn)) & mask

    for _ in range(10):
        for i in range(4):
            quarter(i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return struct.pack("<8I", *s[:4], *s[12:])


def seal(key, aad, message, nonce):
    assert len(nonce) == 24
    return nonce + ChaCha20Poly1305(hchacha20(key, nonce[:16])).encrypt(bytes(4) + nonce[16:], message, aad)


def unseal(key, aad, sealed):
    """The message, or None"""
    if len(sealed) < 40:
        return None
    try:
        return ChaCha20Poly1305(hchacha20(key, sealed[:16])).decrypt(bytes(4) + sealed[16:24], sealed[24:], aad)
    except InvalidTag:
        return None


def argon2id(password, salt, m_kib, t, p):
    return hash_secret_raw(password, salt, t, m_kib, p, 32, Type.ID, version=0x13)


ROOT_KEYS = {
    "file_wrap": ("file-wrap", 32),
    "older_roots": ("older-roots", 32),
    "name_key": ("entry-name", 64),
    "check": ("root-check", 32),
}


def root_key(name, vault_id, root):
    label, length = ROOT_KEYS[name]
    return kdf(vault_id, root, "clatra/v1/" + label, length=length)


def epoch_key(label, vault_id, root, epoch):
    """The keys of the configuration that `v1` still shows"""
    return kdf(vault_id, root, "clatra/v1/" + label, struct.pack(">I", epoch))


# CBOR


def encode(value):
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        size = next(k for k in (1, 2, 4, 8) if n < 1 << 8 * k)
        return bytes([major << 5 | 23 + size.bit_length()]) + n.to_bytes(size, "big")

    if value is None or isinstance(value, bool):
        return {None: b"\xf6", True: b"\xf5", False: b"\xf4"}[value]
    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    return head(4, len(value)) + b"".join(map(encode, value))


class Odd:
    """Stands for something that no form has. Its fault is noted already, so nobody needs to note its type too."""


ODD = Odd()


class Faults(list):
    """What is wrong with a file, as (word of the reference, what)"""

    def add(self, what, word="Malformed"):
        self.append((word, what))

    def need(self, holds, what, word="Malformed"):
        if not holds:
            self.add(what, word)
        return bool(holds)

    def bytes(self, value, length, what):
        if value is ODD:
            return False
        return self.need(
            isinstance(value, bytes) and length in (None, len(value)), f"{what}: not {length or 'any'} bytes"
        )

    def number(self, value, low, high, what):
        if value is ODD:
            return False
        return self.need(type(value) is int and low <= value <= high, f"{what}: not from {low} to {high}")

    def hashes(self, value, what):
        """A list of hashes: one byte string, in ascending order, none twice"""
        if not self.bytes(value, None, what):
            return []
        self.need(len(value) % 32 == 0, f"{what}: length")
        out = [value[i : i + 32] for i in range(0, len(value) // 32 * 32, 32)]
        self.need(all(a <= b for a, b in zip(out, out[1:])), f"{what}: order")
        self.need(len(set(out)) == len(out), f"{what}: one twice")
        return out

    def array(self, value, length, what):
        """The elements, or None if there are not as many as there should be: then nobody knows which is which"""
        if value is ODD or not self.need(isinstance(value, list), f"{what}: no array"):
            return None
        return value if self.need(len(value) == length, f"{what}: {len(value)} fields instead of {length}") else None


class CutShort(Exception):
    pass


class Decoded:
    """An array. Notes what is not canonical and goes on as long as it can. `starts` are the places of its elements."""

    def __init__(self, data, faults, what):
        self.data, self.faults, self.what, self.starts, self.at = data, faults, what, [], 0
        try:
            self.value = self.item(0)
        except CutShort as why:
            faults.add(f"{what}: {why}")
            self.value = ODD
            return
        if faults.need(isinstance(self.value, list), f"{what}: no array"):
            faults.need(self.at == len(data), f"{what}: something after the end")
        else:
            self.value = ODD

    def item(self, depth):
        if depth > 16:
            raise CutShort("too deep")
        if self.at >= len(self.data):
            raise CutShort("ends too early")
        major, info = self.data[self.at] >> 5, self.data[self.at] & 31
        self.at += 1
        n = info
        if info == 31 and major == 4:
            self.faults.add(f"{self.what}: array without length")
            out = []
            while self.data[self.at : self.at + 1] != b"\xff":
                self.element(out, depth)
            self.at += 1
            return out
        if info > 27:
            raise CutShort("no length")
        if info > 23:
            size = 1 << info - 24
            n = int.from_bytes(self.take(size), "big")
            if major != 7:
                self.faults.need(n >= (24 if size == 1 else 1 << 4 * size), f"{self.what}: a number longer than needed")
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            return self.take(n)
        if major == 3:
            try:
                return self.take(n).decode()
            except UnicodeDecodeError:
                self.faults.add(f"{self.what}: text that is not UTF-8")
                return ODD
        if major == 4:
            out = []
            for _ in range(n):
                self.element(out, depth)
            return out
        if major == 7 and info in (20, 21, 22):
            return {20: False, 21: True, 22: None}[info]
        if major == 7:
            self.faults.add(f"{self.what}: a value that is not used")
            return ODD
        raise CutShort("a map or a tag")

    def element(self, out, depth):
        if depth == 0:
            self.starts.append(self.at)
        out.append(self.item(depth + 1))

    def take(self, n):
        if n > len(self.data) - self.at:
            raise CutShort("ends too early")
        self.at += n
        return self.data[self.at - n : self.at]

    def signed(self):
        """The bytes that the last element signs: the array without it, however the array begins"""
        if self.data[0] == 0x9F:
            return b"\x9f" + self.data[1 : self.starts[-1]] + b"\xff"
        return bytes([self.data[0] - 1]) + self.data[1 : self.starts[-1]]


# Ed25519, strict, by hand: libraries differ in what they accept

P = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
NEUTRAL = (0, 1, 1, 0)


def point(data):
    """The point that 32 bytes encode, or None"""
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & (1 << 255) - 1
    if y >= P:
        return None
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    x = u * v**3 * pow(u * v**7, (P - 5) // 8, P) % P
    if v * x * x % P != u:
        x = x * pow(2, (P - 1) // 4, P) % P
    if v * x * x % P != u or x == 0 and sign:
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


def add(p, q):
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % P, (p[1] + p[0]) * (q[1] + q[0]) % P
    c, d = 2 * p[3] * q[3] * D % P, 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def times(n, p):
    out = NEUTRAL
    while n:
        if n & 1:
            out = add(out, p)
        p = add(p, p)
        n >>= 1
    return out


def packed(p):
    z = pow(p[2], -1, P)
    return (p[1] * z % P | (p[0] * z % P & 1) << 255).to_bytes(32, "little")


BASE = point((4 * pow(5, -1, P) % P).to_bytes(32, "little"))


@functools.lru_cache(None)
def usable_point(data):
    """The point if it is one that a key or a signature may have: not of small order"""
    p = point(data)
    return p if p and packed(times(8, p)) != packed(NEUTRAL) else None


def ed25519_valid(key, message, signature):
    a, r, s = usable_point(key), usable_point(signature[:32]), int.from_bytes(signature[32:], "little")
    if len(signature) != 64 or not a or not r or s >= ORDER:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little") % ORDER
    minus_a = (P - a[0], a[1], 1, P - a[3])
    return packed(add(times(s, BASE), times(k, minus_a))) == signature[:32]


# ML-KEM-768 (FIPS 203): only the encapsulation, because no package takes its random bytes from outside

Q = 3329
ZETAS = [pow(17, int(f"{i:07b}"[::-1], 2), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * int(f"{i:07b}"[::-1], 2) + 1, Q) for i in range(128)]


def ntt(f):
    f, k, step = f[:], 1, 128
    while step >= 2:
        for start in range(0, 256, 2 * step):
            zeta, k = ZETAS[k], k + 1
            for j in range(start, start + step):
                t = zeta * f[j + step] % Q
                f[j], f[j + step] = (f[j] + t) % Q, (f[j] - t) % Q
        step //= 2
    return f


def ntt_back(f):
    f, k, step = f[:], 127, 2
    while step <= 128:
        for start in range(0, 256, 2 * step):
            zeta, k = ZETAS[k], k - 1
            for j in range(start, start + step):
                f[j], f[j + step] = (f[j] + f[j + step]) % Q, zeta * (f[j + step] - f[j]) % Q
        step *= 2
    return [x * 3303 % Q for x in f]


def scalar(fs, gs):
    """The sum of the products of polynomials, in the form after `ntt`"""
    out = [0] * 256
    for f, g in zip(fs, gs):
        for i, gamma in enumerate(GAMMAS):
            a, b, c, d = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
            out[2 * i] += a * c + b * d % Q * gamma
            out[2 * i + 1] += a * d + b * c
    return [x % Q for x in out]


def unpack(data, bits):
    n = int.from_bytes(data, "little")
    return [n >> bits * i & (1 << bits) - 1 for i in range(len(data) * 8 // bits)]


def compress(f, bits):
    n = sum((((x << bits) + Q // 2) // Q & (1 << bits) - 1) << bits * i for i, x in enumerate(f))
    return n.to_bytes(32 * bits, "little")


def uniform(seed):
    stream, out = hashlib.shake_128(seed).digest(168 * 8), []
    for d in unpack(stream, 12):
        if d < Q:
            out.append(d)
    assert len(out) >= 256
    return out[:256]


def small(seed, n):
    bits = unpack(hashlib.shake_256(seed + bytes([n])).digest(128), 1)
    return [(bits[i] + bits[i + 1] - bits[i + 2] - bits[i + 3]) % Q for i in range(0, 1024, 4)]


@functools.lru_cache(None)
def kem_matrix(rho):
    return [[uniform(rho + bytes([i, j])) for j in range(3)] for i in range(3)]


def mlkem_encapsulate(key, m):
    """(shared, ciphertext)"""
    both = hashlib.sha3_512(m + hashlib.sha3_256(key).digest()).digest()
    shared, r = both[:32], both[32:]
    t = [unpack(key[384 * i : 384 * i + 384], 12) for i in range(3)]
    y = [ntt(small(r, i)) for i in range(3)]
    out = b""
    for i, row in enumerate(kem_matrix(key[1152:])):
        out += compress([(a + b) % Q for a, b in zip(ntt_back(scalar(row, y)), small(r, 3 + i))], 10)
    message = [bit * (Q + 1) // 2 for bit in unpack(m, 1)]
    v = [(a + b + c) % Q for a, b, c in zip(ntt_back(scalar(t, y)), small(r, 6), message)]
    return shared, out + compress(v, 4)


# X-Wing, identities and signatures


def raw(key):
    return key.public_key().public_bytes_raw()


def x25519_shared(private, public):
    try:
        return x25519.X25519PrivateKey.from_private_bytes(private).exchange(
            x25519.X25519PublicKey.from_public_bytes(public)
        )
    except ValueError:  # all zeros, which this format uses like any other result
        return bytes(32)


def xwing_shared(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + bytes.fromhex("5c2e2f2f5e5c")).digest()


def encapsulate(key, randomness):
    """Every value inside, by the names in the vectors"""
    assert len(randomness) == 64
    ss_m, ct_m = mlkem_encapsulate(key[:1184], randomness[:32])
    ct_x, ss_x = (
        raw(x25519.X25519PrivateKey.from_private_bytes(randomness[32:])),
        x25519_shared(randomness[32:], key[1184:]),
    )
    return {
        "ss_m": ss_m,
        "ss_x": ss_x,
        "ct_x": ct_x,
        "kem_ct": ct_m + ct_x,
        "shared": xwing_shared(ss_m, ss_x, ct_x, key[1184:]),
    }


class KemKey:
    def __init__(self, seed):
        assert len(seed) == 32
        both = hashlib.shake_256(seed).digest(96)
        self.d_z, self.sk_x = both[:64], both[64:]
        self.ml_kem = mlkem.MLKEM768PrivateKey.from_seed_bytes(self.d_z)
        self.pk_x = raw(x25519.X25519PrivateKey.from_private_bytes(self.sk_x))
        self.public = raw(self.ml_kem) + self.pk_x

    def decapsulate(self, kem_ct):
        ss_m, ct_x = self.ml_kem.decapsulate(kem_ct[:1088]), kem_ct[1088:]
        ss_x = x25519_shared(self.sk_x, ct_x)
        return {"ss_m": ss_m, "ss_x": ss_x, "ct_x": ct_x, "shared": xwing_shared(ss_m, ss_x, ct_x, self.pk_x)}


def kem_key_good(key):
    return all(x < Q for x in unpack(key[:1152], 12))


def identifier(signing_key, kem_key):
    return sha256(b"clatra/v1/member" + signing_key + kem_key)


class Identity:
    def __init__(self, seeds):
        assert len(seeds) == 96
        self.seeds, self.kem = seeds, KemKey(seeds[64:])
        self.signing_key = raw(mldsa.MLDSA65PrivateKey.from_seed_bytes(seeds[:32])) + raw(
            ed25519.Ed25519PrivateKey.from_private_bytes(seeds[32:64])
        )
        self.id = identifier(self.signing_key, self.kem.public)


@functools.lru_cache(None)
def identity(seeds):
    return Identity(seeds)


def signature_valid(signing_key, label, message, signature):
    if len(signature) != SIGNATURE:
        return False
    message = label.encode() + message
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(signing_key[:1952]).verify(signature[:3309], message)
    except InvalidSignature:
        return False
    return ed25519_valid(signing_key[1952:], message, signature[3309:])


def fingerprint_bytes(signing_key, kem_key):
    return sha256(b"clatra/v1/fingerprint" + kem_key + signing_key)[:20]


def base32(data):
    return base64.b32encode(data).decode().rstrip("=")


def in_fours(text):
    return " ".join(text[i : i + 4] for i in range(0, len(text), 4))


def fingerprint(signing_key, kem_key, words):
    """The three forms: text, link, words"""
    data = fingerprint_bytes(signing_key, kem_key)
    bits = int.from_bytes(data, "big") << 5 | sha256(b"clatra/v1/fingerprint-words" + data)[0] >> 3
    text = base32(data)
    return in_fours(text), "clatra:fp1:" + text, " ".join(words[bits >> 11 * i & 2047] for i in reversed(range(15)))


def recovery_text(key):
    return in_fours(base32(key) + base32(sha256(b"clatra/v1/recovery-check" + key)[:3])[:4])


# Wrappings of a root and of an identity

SLOT_ROOT = "clatra/v1/slot-root"
SLOT_LABELS = {1: "clatra/v1/slot-password", 2: "clatra/v1/slot-recovery", 3: "clatra/v1/slot-keyfile"}


def wrap_root(kem_key, root, randomness):
    """64 random bytes for the encapsulation, then the nonce"""
    inside = encapsulate(kem_key, randomness[:64])
    inside["context"] = sha256(inside["kem_ct"]) + sha256(kem_key)
    inside["kek"] = kdf(b"", inside["shared"], SLOT_ROOT, inside["context"])
    inside["wrapped_root"] = seal(inside["kek"], SLOT_ROOT.encode(), root, randomness[64:])
    return inside


def unwrap_root(kem, kem_ct, wrapped):
    kek = kdf(b"", kem.decapsulate(kem_ct)["shared"], SLOT_ROOT, sha256(kem_ct) + sha256(kem.public))
    return unseal(kek, SLOT_ROOT.encode(), wrapped)


def normalized(name):
    return unicodedata.normalize("NFC", name)


def way_key(kind, password=None, cost=None, recovery_key=None, key_file=None):
    """What leads to the key that encrypts an identity, by the names in the vectors"""
    out = {}
    if key_file is not None:
        out["key_file_hash"] = sha256(key_file)
    if kind == 1:
        out["password_nfc_utf8"] = normalized(password.decode()).encode()
        out["argon2id"] = argon2id(out["password_nfc_utf8"], *cost)
        out["ikm"] = out["argon2id"] + out.get("key_file_hash", b"")
    elif kind == 2:
        out["ikm"], out["recovery_key_text"] = recovery_key, recovery_text(recovery_key)
    else:
        out["ikm"] = out["key_file_hash"]
    out["kek"] = kdf(b"", out["ikm"], SLOT_LABELS[kind])
    return out


# The readers. Each returns what it read and the faults.


def public_keys(signing_key, kem_key, faults):
    """Whether a signature can be checked with the first one"""
    if faults.bytes(kem_key, KEM_KEY, "X-Wing key"):
        faults.need(kem_key_good(kem_key), "X-Wing key: its ML-KEM half is not good")
    return faults.bytes(signing_key, SIGNING_KEY, "signing key") and faults.need(
        usable_point(signing_key[1952:]), "signing key: its Ed25519 half is not good"
    )


def file_name(name, expected, faults, word="Malformed"):
    faults.need(name == expected, "name of the file", word)


def check_signature(outer, signing_key, label, faults):
    """The last element is the signature, over the bytes that are really there."""
    signature = outer.value[-1]
    if isinstance(signature, bytes) and len(signature) == SIGNATURE:
        faults.need(signature_valid(signing_key, label, outer.signed(), signature), "signature", "BadSignature")


def unknown_version(version):
    return f"UnknownVersion({version})"


class Change:
    """`keys`: signing keys known from other changes, by identifier"""

    def __init__(self, data, name, vault_id, keys):
        self.faults = faults = Faults()
        self.outcome, self.entries, self.hash = None, {}, sha256(data)
        file_name(name, self.hash.hex() + ".clc", faults)
        if not faults.need(len(data) <= MAX_CHANGE, "too long", "TooLarge"):
            return
        outer = Decoded(data, faults, "change")
        fields = faults.array(outer.value, 5, "change")
        if fields is None:
            return
        version, vault, self.signer, body, signature = fields
        known_version = not faults.number(version, 1, 65535, "version") or version == 1
        if faults.bytes(vault, 16, "vault_id"):
            faults.need(vault == vault_id, "another storage", "AuthFailed")
        signer_read = faults.bytes(self.signer, 32, "signer")
        if known_version:
            faults.bytes(signature, SIGNATURE, "signature")
            if faults.bytes(body, None, "body"):
                self.body(body, vault_id)
            keys = {**keys, **{i: entry[0] for i, entry in self.entries.items()}}
        else:
            self.outcome = unknown_version(version)
            faults.need(isinstance(signature, bytes) and len(signature) == SIGNATURE, "signature", "BadSignature")
        if signer_read and faults.need(self.signer in keys, "nobody gives the keys of the signer", "UnknownSigner"):
            check_signature(outer, keys[self.signer], "clatra/v1/sign-config", faults)

    def body(self, data, vault_id):
        faults = self.faults
        by_owner = self.signer is not ODD and self.signer[:16] == vault_id
        fields = faults.array(Decoded(data, faults, "body").value, 4, "body")
        if fields is None:
            return
        people, known, root, self.padding = fields
        self.known, self.older = faults.hashes(known, "known"), []
        if self.padding is not ODD:
            faults.need(self.padding is None or isinstance(self.padding, bool), "padding: neither null nor a boolean")
        self.root(root)
        ids, marks = [], 0
        for entry in people if faults.need(isinstance(people, list), "people: no array") else []:
            identifier_, mark = self.entry(entry, vault_id)
            ids.append(identifier_)
            marks += mark
        faults.need(all(a <= b for a, b in zip(ids, ids[1:])), "people: order")
        faults.need(len(set(ids)) == len(ids), "people: one twice")
        if any(i[:16] == vault_id for i in ids):
            faults.need(self.padding is not None, "entry of the Owner without padding")
            faults.need(marks == 1, f"entry of the Owner and {marks} entries with mark 1")
        elif self.padding is None or isinstance(self.padding, bool):
            faults.need(self.padding is None, "padding without an entry of the Owner")
        plain = all(role < 3 and not mark for _, _, role, _, mark in self.entries.values())
        faults.need(by_owner or plain, "role 3 or 4 or mark 1, but not by the Owner")
        faults.need(not set(self.known) & set(self.older), "a hash in known and in older")
        faults.need(by_owner or self.known or self.older, "not by the Owner, and knows no change", "NotAMember")

    def entry(self, entry, vault_id):
        faults = self.faults
        fields = faults.array(entry, 5, "entry")
        if fields is None:
            return b"", 0
        signing_key, kem_key, role, files, mark = fields
        public_keys(signing_key, kem_key, faults)
        both = isinstance(signing_key, bytes) and isinstance(kem_key, bytes)
        id_ = identifier(signing_key, kem_key) if both else b""
        owner = id_[:16] == vault_id
        if not faults.number(mark, 0, 1, "mark"):
            mark = 0
        lists = files if files is None or files is ODD else faults.hashes(files, "files")
        if faults.number(role, 0, 4, "role"):
            faults.need((role == 4) == owner, "role 4 and the identifier of the Owner do not go together")
            faults.need(not mark or role in (2, 3), "mark 1 with this role")
            if files is not ODD:
                faults.need((files is not None) == (role < 2), "files with this role")
        else:
            role = 0
        self.entries[id_] = signing_key, kem_key, role, lists, mark
        return id_, mark

    def root(self, root):
        faults = self.faults
        fields = faults.array(root, 4, "root")
        if fields is None:
            return
        self.check, older, self.sealed, wraps = fields
        faults.bytes(self.check, 32, "check")
        self.older = faults.hashes(older, "older")
        if self.sealed is not ODD:
            faults.need((self.sealed is None) == (not self.older), "sealed is there exactly if older is not empty")
            if self.sealed is not None and self.older and faults.bytes(self.sealed, None, "sealed"):
                faults.need(len(self.sealed) == 40 + 32 * len(self.older), "sealed: length")
        self.wraps = {}
        if wraps is ODD or not faults.need(isinstance(wraps, list) and wraps, "wraps: none"):
            return
        ids = []
        for wrap in wraps:
            fields = faults.array(wrap, 3, "wrapping")
            if fields is None:
                continue
            id_, kem_ct, wrapped = fields
            if faults.bytes(id_, 32, "wrapping: identifier"):
                ids.append(id_)
                self.wraps[id_] = kem_ct, wrapped
            faults.bytes(kem_ct, KEM_CT, "kem_ct")
            faults.bytes(wrapped, 72, "wrapped_root")
        faults.need(all(a <= b for a, b in zip(ids, ids[1:])), "wraps: order")
        faults.need(len(set(ids)) == len(ids), "wraps: one person twice")

    def open_root(self, person, vault_id):
        """The root that a wrapping gives to this person, or None"""
        if person.id not in self.wraps:
            return None
        root = unwrap_root(person.kem, *self.wraps[person.id])
        return root if root and root_key("check", vault_id, root) == self.check else None

    def open_older(self, root, vault_id):
        """The roots in `sealed`, by change, or None"""
        if not self.older:
            return {}
        key = root_key("older_roots", vault_id, root)
        plain = unseal(key, b"clatra/v1/older-roots" + vault_id + b"".join(self.older), self.sealed)
        return plain and {h: plain[32 * i : 32 * i + 32] for i, h in enumerate(self.older)}


def way_fields(kind, data):
    """The fields of a way of kind 1 to 3 if a program may try it, otherwise None"""
    faults = Faults()
    fields = faults.array(Decoded(data, faults, "way").value, 5 if kind == 1 else 1, "way")
    if fields is None:
        return None
    faults.bytes(fields[0], 136, "wrapped_identity")
    if kind == 1:
        cost_faults(*fields[1:4], faults)
        faults.bytes(fields[4], 16, "salt")
    return None if faults else fields


def cost_faults(m_kib, t, p, faults):
    for value, low, high, what in ((m_kib, 65536, 4194304, "memory"), (t, 3, 64, "passes"), (p, 1, 16, "parallelism")):
        if faults.number(value, 0, 2**32 - 1, what):
            faults.need(value >= low, f"{what}: too low", "WeakKdfParams")
            faults.need(value <= high, f"{what}: too high", "ExcessiveKdfParams")


class Ways:
    """`name` is None if the file is inside a request"""

    def __init__(self, data, name, vault_id, keys):
        self.faults = faults = Faults()
        self.outcome, self.hash, self.ways = None, sha256(data), []
        if name is not None:
            file_name(name, self.hash.hex() + ".clw", faults)
        faults.need(len(data) <= MAX_WAYS, "too long", "TooLarge")
        outer = Decoded(data, faults, "ways")
        if isinstance(outer.value, list) and outer.value and type(outer.value[0]) is int and 1 < outer.value[0] < 65536:
            self.outcome = unknown_version(outer.value[0])
            return
        fields = faults.array(outer.value, 6, "ways")
        if fields is None:
            return
        version, vault, self.member, replaces, ways, signature = fields
        faults.number(version, 1, 1, "version")
        if faults.bytes(vault, 16, "vault_id"):
            faults.need(vault == vault_id, "another storage", "AuthFailed")
        member_read = faults.bytes(self.member, 32, "member")
        self.replaces = faults.hashes(replaces, "replaces")
        if ways is not ODD and faults.need(isinstance(ways, list) and 1 <= len(ways) <= 16, "not 1 to 16 ways"):
            for way in ways:
                kind, data = faults.array(way, 2, "way") or (ODD, ODD)
                if faults.number(kind, 1, 65535, "kind") & faults.bytes(data, None, "fields"):
                    faults.need(len(data) <= 1024, "fields: too long")
                    self.ways.append((kind, data))
        faults.bytes(signature, SIGNATURE, "signature")
        if member_read and faults.need(self.member in keys, "nobody gives the keys of the member", "UnknownSigner"):
            check_signature(outer, keys[self.member], "clatra/v1/sign-ways", faults)

    def tried(self, vault_id):
        """For each way whether a program tries it. The Owner's identity is only ever under a recovery key."""
        owner = self.member[:16] == vault_id
        return [
            kind <= 3 and way_fields(kind, data) is not None and not (owner and kind != 2) for kind, data in self.ways
        ]


class Request:
    """`with_ways`: the form with field 6. The one before it is still in `v1`."""

    def __init__(self, data, name, vault_id, with_ways=True):
        self.faults = faults = Faults()
        self.outcome = None
        faults.need(len(data) <= (MAX_REQUEST if with_ways else MAX_REQUEST_BEFORE), "too long", "TooLarge")
        outer = Decoded(data, faults, "request")
        if isinstance(outer.value, list) and outer.value and type(outer.value[0]) is int and 1 < outer.value[0] < 65536:
            self.outcome = unknown_version(outer.value[0])
            return
        self.fields = fields = faults.array(outer.value, 8 if with_ways else 7, "request")
        if fields is None:
            return
        version, vault, signing_key, kem_key, created, shown = fields[:6]
        faults.number(version, 1, 1, "version")
        if faults.bytes(vault, 16, "vault_id"):
            faults.need(vault == vault_id, "another storage", "AuthFailed")
        usable = public_keys(signing_key, kem_key, faults)
        faults.number(created, 0, 2**64 - 1, "time")
        if shown is not None and shown is not ODD and faults.need(isinstance(shown, str), "name: no text"):
            faults.need(1 <= len(shown.encode()) <= 64, "name: not 1 to 64 bytes")
        faults.bytes(fields[-1], SIGNATURE, "signature")
        if not isinstance(signing_key, bytes) or not isinstance(kem_key, bytes):
            return
        id_ = identifier(signing_key, kem_key)
        file_name(name, id_.hex()[:32] + ".clq", faults, "AuthFailed")
        if with_ways and fields[6] is not None and faults.bytes(fields[6], None, "ways"):
            ways = Ways(fields[6], None, vault_id, {id_: signing_key})
            # Whatever is wrong in there, the request is malformed.
            for _, what in ways.faults:
                faults.add(f"ways: {what}")
            faults.need(ways.outcome is None, "ways: of a higher version")
        if usable:
            check_signature(outer, signing_key, "clatra/v1/sign-request", faults)


# Entries


def merkle_root(leaves):
    if not leaves:
        return sha256(b"")
    while len(leaves) > 1:
        pairs = [leaves[i : i + 2] for i in range(0, len(leaves), 2)]
        leaves = [sha256(b"\1" + b"".join(p)) if len(p) == 2 else p[0] for p in pairs]
    return leaves[0]


def padded_length(n):
    if n < 2:
        return n
    e = n.bit_length() - 1
    m = 2 ** max(e - (e.bit_length() if e else 1), 0) - 1
    return n + m & ~m


def base64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def encrypt_name(name_key, parent, name):
    return base64url(AESSIV(name_key).encrypt(name.encode(), [parent]))


def decrypt_name(name_key, parent, encrypted):
    """The bytes of the name, or None"""
    try:
        data = base64.b64decode(encrypted + "=" * (-len(encrypted) % 4), b"-_", validate=True)
        return AESSIV(name_key).decrypt(data, [parent]) if base64url(data) == encrypted else None
    except (ValueError, InvalidTag):
        return None


def name_on_disk(encrypted):
    return encrypted if len(encrypted) <= 140 else base64url(sha256(encrypted.encode()))


def name_allowed(name, making):
    """The rules for names. A code point that the tables do not know is refused only when a name is made."""
    known = all(unicodedata.category(c) != "Cn" for c in name)
    return (
        name not in ("", ".", "..")
        and not set(name) & {"/", "\0"}
        and len(name.encode()) <= 1024
        and (known or not making)
    )


class Entry:
    """A header file (`.clh`), as far as it can be checked without keys"""

    FIELDS = "suite kind root file_id parent name_hash version plain_len meta wrapped_key tree signer".split()

    def __init__(self, data):
        self.faults = faults = Faults()
        self.outcome = None
        fields = faults.array(Decoded(data, faults, "file").value, 4, "file")
        if fields is None:
            return
        self.header, self.signature, self.long_name, leaves = fields
        if not faults.bytes(self.header, None, "header"):
            return
        header = Decoded(self.header, faults, "header").value
        if not faults.need(
            isinstance(header, list) and header and type(header[0]) is int, "header: no array with a suite"
        ):
            return
        if not faults.need(header[0] == 2, "suite", f"UnknownSuite({header[0]})"):
            return
        if not faults.need(len(header) == 12, "header: number of fields"):
            return
        for name, value in zip(self.FIELDS, header):
            setattr(self, name, value)
        for name, length in (
            ("root", 32),
            ("file_id", 16),
            ("parent", 16),
            ("name_hash", 32),
            ("wrapped_key", 72),
            ("tree", 32),
            ("signer", 32),
        ):
            faults.bytes(getattr(self, name), length, name)
        for name in ("version", "plain_len"):
            faults.number(getattr(self, name), 0, 2**64 - 1, name)
        faults.bytes(self.signature, SIGNATURE, "signature")
        if faults.number(self.kind, 1, 3, "kind") and faults.bytes(self.meta, None, "metadata"):
            plain = len(self.meta) - 40
            faults.need(
                plain == {1: 16, 2: 24}.get(self.kind, plain) and (self.kind != 3 or 9 <= plain <= 8 + 4095),
                "metadata: length",
            )
            faults.need(self.kind == 1 or self.plain_len == 0, "a directory or a link with content")
        if self.long_name is not None and faults.bytes(self.long_name, None, "full name"):
            faults.need(sha256(self.long_name) == self.name_hash, "full name: another hash")
        if not faults and faults.bytes(leaves, None, "leaves"):
            self.leaves = [leaves[i : i + 32] for i in range(0, len(leaves), 32)]
            whole = len(leaves) % 32 == 0 and len(self.leaves) == -(-self.plain_len // BLOCK)
            if faults.need(whole, "number of leaves", "Truncated"):
                faults.need(merkle_root(self.leaves) == self.tree, "leaves: another root", "AuthFailed")

    def signed_by(self, signing_key, vault_id):
        return signature_valid(signing_key, "clatra/v1/sign-file", vault_id + self.header, self.signature)

    def open_key(self, file_wrap):
        return unseal(file_wrap, b"clatra/v1/file-key" + self.file_id, self.wrapped_key)

    def open_meta(self, file_key):
        return unseal(file_key, b"clatra/v1/file-meta" + self.file_id + bytes([self.kind]), self.meta)


# The configuration that `v1` still shows: one array of 14 fields, members with slots


class Config:
    def __init__(self, data):
        self.faults = faults = Faults()
        self.outcome, self.members = None, {}
        outer = Decoded(data, faults, "configuration")
        fields = outer.value
        if not isinstance(fields, list) or not fields or fields[0] != 1:
            if isinstance(fields, list) and fields and type(fields[0]) is int:
                self.outcome = unknown_version(fields[0])
            else:
                faults.need(fields is ODD, "configuration: no array with a version")
            return
        if len(fields) > 2 and not faults.need(fields[2] == 2, "suite", f"UnknownSuite({fields[2]})"):
            return
        self.fields = fields = faults.array(fields, 14, "configuration")
        if fields is None:
            return
        (
            _,
            self.vault_id,
            _,
            self.epoch,
            self.seq,
            self.previous,
            self.threshold,
            self.padding,
            members,
            self.roots,
            self.name_key,
            self.signer,
            self.signature,
            self.mac,
        ) = fields
        for value, length, what in (
            (self.vault_id, 16, "vault_id"),
            (self.name_key, 104, "name key"),
            (self.signer, 32, "signer"),
            (self.signature, SIGNATURE, "signature"),
            (self.mac, 64, "authentication code"),
        ):
            faults.bytes(value, length, what)
        faults.number(self.epoch, 0, 2**32 - 1, "epoch")
        faults.number(self.seq, 0, 2**64 - 1, "seq")
        faults.need((self.previous is None) == (self.seq == 0), "hash of the version before exactly if there is one")
        if self.previous is not None:
            faults.bytes(self.previous, 32, "hash of the version before")
        faults.number(self.threshold, 43, 250, "threshold")
        faults.need(isinstance(self.padding, bool), "padding: no boolean")
        faults.need(
            isinstance(self.roots, list)
            and len(self.roots) == self.epoch
            and all(isinstance(r, bytes) and len(r) == 72 for r in self.roots),
            "wrapped roots: not one for each epoch before",
        )
        for member in members if faults.need(isinstance(members, list), "members: no array") else []:
            if faults.array(member, 3, "member") is None:
                continue
            signing_key, kem_key, slots = member
            public_keys(signing_key, kem_key, faults)
            id_ = identifier(signing_key, kem_key)
            faults.need(id_ not in self.members, "one member twice")
            self.members[id_] = signing_key, kem_key, slots
            if faults.need(isinstance(slots, list) and slots, "a member without slots"):
                for slot in slots:
                    slot_faults(slot, faults)

    def message(self):
        return encode(self.fields[:12])

    def hash(self):
        return sha256(encode(self.fields[:13]))

    def signature_good(self, signing_key):
        return signature_valid(signing_key, "clatra/v1/sign-config", self.message(), self.signature)

    def mac_good(self, root):
        key = epoch_key("config-mac", self.vault_id, root, self.epoch)
        return hmac.new(key, self.message() + self.signature, hashlib.sha512).digest() == self.mac

    def open_name_key(self, root):
        return unseal(
            epoch_key("epoch-chain", self.vault_id, root, self.epoch),
            b"clatra/v1/name-key" + self.vault_id,
            self.name_key,
        )


def slot_faults(slot, faults):
    """`[type, kem_ct, wrapped_root, wrapped_identity, memory, passes, parallelism, salt]`, or the first of these"""
    if not faults.need(isinstance(slot, list) and slot and slot[0] in (1, 2, 3, 4), "slot: type"):
        return
    fields = faults.array(slot, {1: 8, 4: 3}.get(slot[0], 4), "slot")
    if fields is None:
        return
    for value, length, what in zip(fields[1:4], (KEM_CT, 72, 136), ("kem_ct", "wrapped_root", "wrapped_identity")):
        faults.bytes(value, length, what)
    if slot[0] == 1:
        cost_faults(*fields[4:7], faults)
        faults.bytes(fields[7], 16, "salt")
