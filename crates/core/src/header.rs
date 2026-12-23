//! Block hash tree, file header and hybrid signatures.
//!
//! The header and its signature are stored apart from the blocks, so signing a
//! file again never changes the file that holds its content.

use ed25519_dalek::Signer as _;
use ml_dsa::{Keypair as _, MlDsa65, Verifier as _};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    access::RootKeys,
    aead::{seal, sealed_len},
    blocks::BLOCK_SIZE,
    cbor::{Reader, Writer},
    entry::EntryKind,
    keys::unwrap_secret,
    types::{FormatError, SUITE, Secret, check_suite},
};

const LABEL_SIGN_FILE: &str = "clatra/v1/sign-file";
const LABEL_FILE_KEY: &str = "clatra/v1/file-key";

const HEADER_FIELDS: usize = 12;

const ML_DSA_SIGNATURE_LEN: usize = 3309;
const ML_DSA_PUBLIC_LEN: usize = 1952;
/// ML-DSA-65 signature followed by the Ed25519 signature.
pub const SIGNATURE_LEN: usize = ML_DSA_SIGNATURE_LEN + 64;
/// ML-DSA-65 public key followed by the Ed25519 public key.
pub const VERIFYING_KEY_LEN: usize = ML_DSA_PUBLIC_LEN + 32;

pub fn leaf_hash(sealed_block: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0x00])
        .chain_update(sealed_block)
        .finalize()
        .into()
}

pub(crate) fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0x01])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// Root of the block hash tree. An unpaired node moves up unchanged, which
/// yields the tree shape of RFC 6962; repeating the last leaf changes the root.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest(b"").into();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => node_hash(l, r),
                _ => pair[0],
            })
            .collect();
    }
    level[0]
}

/// Hybrid ML-DSA-65 + Ed25519 key, stored as its two 32-byte seeds.
pub struct SigningKey {
    ml_dsa: ml_dsa::SigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
}

impl SigningKey {
    pub fn generate() -> (SigningKey, VerifyingKey) {
        let key = SigningKey::from_seed(&Secret::random());
        let public = key.verifying_key();
        (key, public)
    }

    /// ML-DSA seed followed by the Ed25519 seed.
    pub fn from_seed(seed: &Secret<64>) -> SigningKey {
        let (ml, ed) = seed.expose().split_at(32);
        let ml = Zeroizing::new(<[u8; 32]>::try_from(ml).expect("half of 64 bytes"));
        let ed = Zeroizing::new(<[u8; 32]>::try_from(ed).expect("half of 64 bytes"));
        SigningKey {
            ml_dsa: ml_dsa::SigningKey::from_seed((&*ml).into()),
            ed25519: ed25519_dalek::SigningKey::from_bytes(&ed),
        }
    }

    pub fn seed(&self) -> Secret<64> {
        let mut seed = Zeroizing::new([0; 64]);
        seed[..32].copy_from_slice(self.ml_dsa.as_seed());
        seed[32..].copy_from_slice(self.ed25519.as_bytes());
        Secret::from_bytes(*seed)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            ml_dsa: self.ml_dsa.verifying_key(),
            ed25519: self.ed25519.verifying_key(),
        }
    }

    /// Both algorithms sign `label || message`; signing is deterministic.
    pub(crate) fn sign(&self, label: &str, message: &[u8]) -> Vec<u8> {
        let message = [label.as_bytes(), message].concat();
        let ml = ml_dsa::Signer::sign(&self.ml_dsa, &message).encode();
        let ed = self.ed25519.sign(&message).to_bytes();
        [&ml[..], &ed].concat()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerifyingKey {
    ml_dsa: ml_dsa::VerifyingKey<MlDsa65>,
    ed25519: ed25519_dalek::VerifyingKey,
}

impl VerifyingKey {
    pub fn encode(&self) -> Vec<u8> {
        [&self.ml_dsa.encode()[..], self.ed25519.as_bytes()].concat()
    }

    /// Refuses an Ed25519 key that is not the one encoding of its point, or is
    /// of small order. One that only has a part of small order is taken.
    pub fn decode(bytes: &[u8]) -> Result<VerifyingKey, FormatError> {
        if bytes.len() != VERIFYING_KEY_LEN {
            return Err(FormatError::Malformed);
        }
        let (ml, ed) = bytes.split_at(ML_DSA_PUBLIC_LEN);
        let ed = ed.try_into().expect("length checked");
        let ed25519 =
            ed25519_dalek::VerifyingKey::from_bytes(ed).map_err(|_| FormatError::Malformed)?;
        // The library also takes a second encoding of some points, which would
        // give one key two ids, and points of small order, for which anybody
        // can sign.
        if ed25519.to_edwards().compress().as_bytes() != ed || ed25519.is_weak() {
            return Err(FormatError::Malformed);
        }
        Ok(VerifyingKey {
            ml_dsa: ml_dsa::VerifyingKey::decode(ml.try_into().expect("length checked")),
            ed25519,
        })
    }

    /// Valid only if both signatures are valid.
    pub(crate) fn verify(
        &self,
        label: &str,
        message: &[u8],
        sig: &[u8],
    ) -> Result<(), FormatError> {
        if sig.len() != SIGNATURE_LEN {
            return Err(FormatError::BadSignature);
        }
        let message = [label.as_bytes(), message].concat();
        let (ml, ed) = sig.split_at(ML_DSA_SIGNATURE_LEN);
        let ml = ml_dsa::Signature::try_from(ml).map_err(|_| FormatError::BadSignature)?;
        let ed = ed25519_dalek::Signature::from_bytes(ed.try_into().expect("length checked"));
        self.ml_dsa
            .verify(&message, &ml)
            .map_err(|_| FormatError::BadSignature)?;
        self.ed25519
            .verify_strict(&message, &ed)
            .map_err(|_| FormatError::BadSignature)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHeader {
    pub kind: EntryKind,
    /// The root that wraps the file key, by the name of the change that
    /// brought it. Until the switch that is the number of an epoch, see
    /// [`crate::access::change_of_epoch`].
    pub root: [u8; 32],
    pub file_id: [u8; 16],
    pub parent_dir_id: [u8; 16],
    /// SHA-256 of the full encrypted name, before shortening.
    pub enc_name_hash: [u8; 32],
    /// Grows with every change of the file; protects against rollback.
    pub version: u64,
    /// Length of the content stream, including padding. The true size is in
    /// `meta_enc`.
    pub plain_len: u64,
    /// Encrypted [`crate::entry::EntryMeta`].
    pub meta_enc: Vec<u8>,
    pub wrapped_file_key: Vec<u8>,
    pub merkle_root: [u8; 32],
    /// Id of the member who signed the header, see [`crate::slots::member_id`].
    pub signer: [u8; 32],
}

impl FileHeader {
    pub fn encode(&self) -> Vec<u8> {
        Writer::default()
            .array(HEADER_FIELDS)
            .uint(SUITE)
            .uint(self.kind as u8)
            .bytes(&self.root)
            .bytes(&self.file_id)
            .bytes(&self.parent_dir_id)
            .bytes(&self.enc_name_hash)
            .uint(self.version)
            .uint(self.plain_len)
            .bytes(&self.meta_enc)
            .bytes(&self.wrapped_file_key)
            .bytes(&self.merkle_root)
            .bytes(&self.signer)
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<FileHeader, FormatError> {
        let mut f = Reader::new(bytes);
        let fields = f.array()?;
        // It has no suite at all.
        if fields == 0 {
            return Err(FormatError::Malformed);
        }
        check_suite(f.uint()?)?;
        // Only now: another suite can have another number of them.
        if fields != HEADER_FIELDS {
            return Err(FormatError::Malformed);
        }
        let header = FileHeader {
            kind: EntryKind::from_id(f.uint()?)?,
            root: *f.fixed()?,
            file_id: *f.fixed()?,
            parent_dir_id: *f.fixed()?,
            enc_name_hash: *f.fixed()?,
            version: f.uint()?,
            plain_len: f.uint()?,
            meta_enc: f.bytes()?.to_vec(),
            wrapped_file_key: f.bytes()?.to_vec(),
            merkle_root: *f.fixed()?,
            signer: *f.fixed()?,
        };
        f.end()?;
        let is_empty = header.plain_len == 0 && header.merkle_root == merkle_root(&[]);
        let meta_len = header.kind.meta_len();
        let meta_len = sealed_len(*meta_len.start())..=sealed_len(*meta_len.end());
        if (header.kind != EntryKind::File && !is_empty)
            || !meta_len.contains(&header.meta_enc.len())
            || header.wrapped_file_key.len() != sealed_len(32)
        {
            return Err(FormatError::Malformed);
        }
        Ok(header)
    }

    /// SHA-256 of the encoding, without the signature.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// Plaintext length of block `index`, `None` past the end.
    pub fn block_len(&self, index: u64) -> Option<u64> {
        let size = BLOCK_SIZE as u64;
        let rest = self.plain_len.checked_sub(index.checked_mul(size)?)?;
        (rest > 0).then_some(rest.min(size))
    }
}

pub fn sign_header(h: &FileHeader, vault_id: &[u8; 16], sk: &SigningKey) -> Vec<u8> {
    sk.sign(LABEL_SIGN_FILE, &signed_message(h, vault_id))
}

/// Checks the signature only. [`crate::access::verify_file`] also finds the key
/// by the `signer` field.
pub fn verify_header(
    h: &FileHeader,
    vault_id: &[u8; 16],
    sig: &[u8],
    vk: &VerifyingKey,
) -> Result<(), FormatError> {
    vk.verify(LABEL_SIGN_FILE, &signed_message(h, vault_id), sig)
}

/// One identity may belong to several storages; their headers must not mix.
fn signed_message(h: &FileHeader, vault_id: &[u8; 16]) -> Vec<u8> {
    [&vault_id[..], &h.encode()].concat()
}

/// Compares the signed length with the number of blocks actually present.
pub fn check_length(h: &FileHeader, block_count: u64) -> Result<(), FormatError> {
    if h.plain_len.div_ceil(BLOCK_SIZE as u64) != block_count {
        return Err(FormatError::Truncated);
    }
    Ok(())
}

pub fn wrap_file_key(root: &RootKeys, file_id: &[u8; 16], file_key: &Secret<32>) -> Vec<u8> {
    let aad = [LABEL_FILE_KEY.as_bytes(), file_id].concat();
    seal(&root.file_wrap, &aad, file_key.expose())
}

pub fn unwrap_file_key(
    root: &RootKeys,
    file_id: &[u8; 16],
    wrapped: &[u8],
) -> Result<Secret<32>, FormatError> {
    let aad = [LABEL_FILE_KEY.as_bytes(), file_id].concat();
    unwrap_secret(&root.file_wrap, &aad, wrapped)
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER;

    use super::*;
    use crate::blocks::seal_block;

    const VAULT: [u8; 16] = [9; 16];

    fn header() -> FileHeader {
        FileHeader {
            kind: EntryKind::File,
            root: [7; 32],
            file_id: [1; 16],
            parent_dir_id: [2; 16],
            enc_name_hash: [3; 32],
            version: 1,
            plain_len: 0,
            meta_enc: vec![4; 56],
            wrapped_file_key: vec![5; 72],
            merkle_root: merkle_root(&[]),
            signer: [6; 32],
        }
    }

    fn leaves(n: u64) -> Vec<[u8; 32]> {
        let key = Secret::from_bytes([1; 32]);
        (0..n)
            .map(|i| leaf_hash(&seal_block(&key, &[1; 16], i, b"data")))
            .collect()
    }

    #[test]
    fn empty_file() {
        let empty: [u8; 32] = Sha256::digest(b"").into();
        assert_eq!(merkle_root(&[]), empty);
        let (sk, vk) = SigningKey::generate();
        let h = header();
        assert_eq!(
            verify_header(&h, &VAULT, &sign_header(&h, &VAULT, &sk), &vk),
            Ok(())
        );
        assert_eq!(check_length(&h, 0), Ok(()));
    }

    #[test]
    fn tampered_block_changes_root() {
        for n in 1..=5 {
            let good = leaves(n);
            for i in 0..good.len() {
                let mut bad = good.clone();
                bad[i][0] ^= 1;
                assert_ne!(merkle_root(&good), merkle_root(&bad), "leaf {i} of {n}");
            }
        }
    }

    #[test]
    fn swapped_blocks_change_root() {
        let good = leaves(3);
        let mut bad = good.clone();
        bad.swap(0, 2);
        assert_ne!(merkle_root(&good), merkle_root(&bad));
    }

    #[test]
    fn repeated_last_leaf_changes_root() {
        let good = leaves(3);
        let mut bad = good.clone();
        bad.push(good[2]);
        assert_ne!(merkle_root(&good), merkle_root(&bad));
    }

    #[test]
    fn truncation_detected() {
        let mut h = header();
        h.plain_len = 65_536;
        assert_eq!(check_length(&h, 0), Err(FormatError::Truncated));
    }

    #[test]
    fn boundary_exact() {
        let mut h = header();
        h.plain_len = 65_536;
        assert_eq!(check_length(&h, 1), Ok(()));
        assert_eq!(check_length(&h, 2), Err(FormatError::Truncated));
        h.plain_len = 65_537;
        assert_eq!(check_length(&h, 2), Ok(()));
    }

    #[test]
    fn hybrid_needs_both() {
        let (sk, vk) = SigningKey::generate();
        let h = header();
        let sig = sign_header(&h, &VAULT, &sk);
        assert_eq!(sig.len(), SIGNATURE_LEN);
        for i in [0, SIGNATURE_LEN - 64] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert_eq!(
                verify_header(&h, &VAULT, &bad, &vk),
                Err(FormatError::BadSignature)
            );
        }
        assert_eq!(
            verify_header(&h, &VAULT, &sig[..SIGNATURE_LEN - 64], &vk),
            Err(FormatError::BadSignature)
        );
    }

    #[test]
    fn rename_changes_signature() {
        let (sk, vk) = SigningKey::generate();
        let mut h = header();
        let sig = sign_header(&h, &VAULT, &sk);
        h.enc_name_hash[0] ^= 1;
        assert_eq!(
            verify_header(&h, &VAULT, &sig, &vk),
            Err(FormatError::BadSignature)
        );
    }

    #[test]
    fn rollback_field() {
        let (sk, vk) = SigningKey::generate();
        let mut h = header();
        let sig = sign_header(&h, &VAULT, &sk);
        h.version = 2;
        assert_eq!(
            verify_header(&h, &VAULT, &sig, &vk),
            Err(FormatError::BadSignature)
        );
    }

    #[test]
    fn header_encoding_roundtrip() {
        let h = header();
        assert_eq!(FileHeader::decode(&h.encode()), Ok(h));
    }

    #[test]
    fn header_of_another_suite_is_refused() {
        let good = header().encode();
        // The suite is the first field, right after the start of the array.
        assert_eq!(good[1], 2);
        for suite in [1, 3] {
            let mut bytes = good.clone();
            bytes[1] = suite;
            assert_eq!(
                FileHeader::decode(&bytes),
                Err(FormatError::UnknownSuite(suite.into()))
            );
        }
    }

    #[test]
    fn file_key_is_bound_to_file() {
        let root = RootKeys::of(&Secret::from_bytes([1; 32]), &[0; 16], [7; 32]);
        let file_key = Secret::from_bytes([6; 32]);
        let wrapped = wrap_file_key(&root, &[1; 16], &file_key);
        let opened = unwrap_file_key(&root, &[1; 16], &wrapped).unwrap();
        assert_eq!(opened.expose(), file_key.expose());
        assert_eq!(
            unwrap_file_key(&root, &[2; 16], &wrapped).err(),
            Some(FormatError::AuthFailed)
        );
    }

    #[test]
    fn signature_is_bound_to_the_vault() {
        let (sk, vk) = SigningKey::generate();
        let h = header();
        let sig = sign_header(&h, &VAULT, &sk);
        assert_eq!(
            verify_header(&h, &[8; 16], &sig, &vk),
            Err(FormatError::BadSignature)
        );
    }

    /// Name, key, the halves of the signature of `clatra`, and whether it is
    /// valid; `None` if the key is refused already.
    type Ed25519Case = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        Option<bool>,
    );

    /// Keys and signatures that libraries do not agree about.
    const ED25519: [Ed25519Case; 10] = [
        (
            "ordinary",
            "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
            "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb207",
            "98b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
            Some(true),
        ),
        (
            "key with y = p + 3",
            "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb207",
            "98b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
            None,
        ),
        (
            "key of order 8",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb207",
            "98b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
            None,
        ),
        (
            "key 1, the neutral point",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb207",
            "98b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
            None,
        ),
        (
            "key 1 with the sign bit set",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb207",
            "98b3e6ec48fa42f498a04d3b313337290d516656e60292b6d5fc21a9d4b4c402",
            None,
        ),
        (
            "key with a part of small order, equation holds",
            "0a06fdf8ce116e7c90d84c351a6c2769007c6bce6e082dd74eadffa304a62f08",
            "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
            "ad84a0f523c575fffedbb0555913645419ba0ba358cf3f481c0c2b9a36a9b70c",
            Some(true),
        ),
        (
            "key with a part of small order, equation holds only with the cofactor",
            "0a06fdf8ce116e7c90d84c351a6c2769007c6bce6e082dd74eadffa304a62f08",
            "b3868b41748c1c321cde4d1ec5743e2bda83ba77cebbf5ac95015d4f217e76d2",
            "b3e0c4ddbee286a9d17b7fdaffb822c9be097b11b5b560f93475e44a910ade0e",
            Some(false),
        ),
        (
            "R with a part of small order, equation holds only with the cofactor",
            "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
            "06d2a8813067b6f84d8a7171829b25a1678dae10394b8ffb2b0225ff64a46940",
            "f714666fb339e5ab5d1575d1e1b3bd115dca536d72e6e0cfc4309781a936150f",
            Some(false),
        ),
        (
            "R of small order, equation holds",
            "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "30c29d1570f03336ae30786a2593bd9ef1dc6862e60aab8c4f1cb5805f48330e",
            Some(false),
        ),
        (
            "S plus the group order",
            "69131c86157777c837d7074bdb94a8dfa59ee7d49fb7ad874c7492588f392015",
            "865ca826cf4701ca5a27c8d04dcc4240b481831b5c8fa53119dd063b123eb207",
            "8587dc49635d554c6f3d45de0f2d163e0d516656e60292b6d5fc21a9d4b4c412",
            Some(false),
        ),
    ];

    #[test]
    fn ed25519_keys_and_signatures_are_taken_by_one_rule() {
        let hex = |text: &str| HEXLOWER.decode(text.as_bytes()).unwrap();
        // The other half is in order each time.
        let (sk, vk) = SigningKey::generate();
        let ml_key = &vk.encode()[..ML_DSA_PUBLIC_LEN];
        let ml_signature = &sk.sign("cla", b"tra")[..ML_DSA_SIGNATURE_LEN];
        for (name, key, r, s, expected) in ED25519 {
            let key = [ml_key, &hex(key)].concat();
            let signature = [ml_signature, &hex(r), &hex(s)].concat();
            let result = VerifyingKey::decode(&key);
            let Some(is_valid) = expected else {
                assert_eq!(result, Err(FormatError::Malformed), "{name}");
                continue;
            };
            let vk = result.expect(name);
            assert_eq!(vk.encode(), key, "{name}");
            let checked = vk.verify("cla", b"tra", &signature);
            let expected = match is_valid {
                true => Ok(()),
                false => Err(FormatError::BadSignature),
            };
            assert_eq!(checked, expected, "{name}");
        }
    }
}
