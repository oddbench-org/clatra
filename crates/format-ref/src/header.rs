//! Block hash tree, file header and hybrid signatures.
//!
//! The header and its signature are stored apart from the blocks, so signing a
//! file again never changes the file that holds its content.

use ed25519_dalek::Signer as _;
use ml_dsa::{Keypair as _, MlDsa65, Verifier as _};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    aead::{seal_with, sealed_len},
    blocks::BLOCK_SIZE,
    cbor,
    entry::EntryKind,
    keys::{RootKeys, unwrap_secret},
    types::{Entropy, FormatError, SUITE, Secret, check_suite, fill_random},
};

const LABEL_SIGN_FILE: &str = "clatra/v1/sign-file";
const LABEL_FILE_KEY: &str = "clatra/v1/file-key";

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
                [l, r] => Sha256::new()
                    .chain_update([0x01])
                    .chain_update(l)
                    .chain_update(r)
                    .finalize()
                    .into(),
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

    pub fn decode(bytes: &[u8]) -> Result<VerifyingKey, FormatError> {
        if bytes.len() != VERIFYING_KEY_LEN {
            return Err(FormatError::Malformed);
        }
        let (ml, ed) = bytes.split_at(ML_DSA_PUBLIC_LEN);
        Ok(VerifyingKey {
            ml_dsa: ml_dsa::VerifyingKey::decode(ml.try_into().expect("length checked")),
            ed25519: decode_ed25519(ed.try_into().expect("length checked"))?,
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
        let ed = ed.try_into().expect("length checked");
        self.ml_dsa
            .verify(&message, &ml)
            .map_err(|_| FormatError::BadSignature)?;
        verify_with_ed25519(&self.ed25519, &message, ed)
    }
}

/// Takes the one encoding of a point that is not of small order. A point that
/// only has a part of small order is good.
fn decode_ed25519(bytes: &[u8; 32]) -> Result<ed25519_dalek::VerifyingKey, FormatError> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| FormatError::Malformed)?;
    // The library also takes y + p and the sign of x = 0.
    if key.to_edwards().compress().as_bytes() != bytes || key.is_weak() {
        return Err(FormatError::Malformed);
    }
    Ok(key)
}

/// The equation without the cofactor: `R` has to be the encoding of
/// `[S]B - [k]A` and not of small order, and `S` below the group order.
fn verify_with_ed25519(
    key: &ed25519_dalek::VerifyingKey,
    message: &[u8],
    sig: &[u8; 64],
) -> Result<(), FormatError> {
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(sig))
        .map_err(|_| FormatError::BadSignature)
}

/// The Ed25519 half of a signature on its own: a key that is not good is
/// `Malformed`, a signature that is not valid `BadSignature`.
pub fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    sig: &[u8; 64],
) -> Result<(), FormatError> {
    verify_with_ed25519(&decode_ed25519(public_key)?, message, sig)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHeader {
    pub kind: EntryKind,
    /// Names the root that wraps the file key: the hash of the change that
    /// brought it. In the earlier form the number of the epoch, see
    /// [`crate::config::root_of_epoch`].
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
        cbor::encode(vec![
            SUITE.into(),
            (self.kind as u8).into(),
            cbor::bytes(&self.root),
            cbor::bytes(&self.file_id),
            cbor::bytes(&self.parent_dir_id),
            cbor::bytes(&self.enc_name_hash),
            self.version.into(),
            self.plain_len.into(),
            cbor::bytes(&self.meta_enc),
            cbor::bytes(&self.wrapped_file_key),
            cbor::bytes(&self.merkle_root),
            cbor::bytes(&self.signer),
        ])
    }

    /// Names this version of the entry in the configuration. The signature is
    /// not part of it.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    pub fn decode(bytes: &[u8]) -> Result<FileHeader, FormatError> {
        let mut f = cbor::decode(bytes)?;
        check_suite(f.int()?)?;
        let header = FileHeader {
            kind: EntryKind::from_id(f.int()?)?,
            root: f.array()?,
            file_id: f.array()?,
            parent_dir_id: f.array()?,
            enc_name_hash: f.array()?,
            version: f.int()?,
            plain_len: f.int()?,
            meta_enc: f.bytes()?,
            wrapped_file_key: f.bytes()?,
            merkle_root: f.array()?,
            signer: f.array()?,
        };
        f.finish()?;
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

/// Checks the signature only. [`crate::config::verify_file`] also finds the key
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

pub fn wrap_file_key(keys: &RootKeys, file_id: &[u8; 16], file_key: &Secret<32>) -> Vec<u8> {
    wrap_file_key_with(keys, file_id, file_key, &mut fill_random)
}

pub(crate) fn wrap_file_key_with(
    keys: &RootKeys,
    file_id: &[u8; 16],
    file_key: &Secret<32>,
    rng: Entropy<'_>,
) -> Vec<u8> {
    let aad = [LABEL_FILE_KEY.as_bytes(), file_id].concat();
    seal_with(&keys.file_wrap, &aad, file_key.expose(), rng)
}

pub fn unwrap_file_key(
    keys: &RootKeys,
    file_id: &[u8; 16],
    wrapped: &[u8],
) -> Result<Secret<32>, FormatError> {
    let aad = [LABEL_FILE_KEY.as_bytes(), file_id].concat();
    unwrap_secret(&keys.file_wrap, &aad, wrapped)
}

#[cfg(test)]
mod tests {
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
    fn hash_covers_the_header_and_not_the_signature() {
        let h = header();
        assert_eq!(h.hash(), *Sha256::digest(h.encode()));
        let mut other = h.clone();
        other.root[31] ^= 1;
        assert_ne!(h.hash(), other.hash());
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
        let keys = RootKeys::of(&Secret::from_bytes([1; 32]), &[0; 16]);
        let file_key = Secret::from_bytes([6; 32]);
        let wrapped = wrap_file_key(&keys, &[1; 16], &file_key);
        let opened = unwrap_file_key(&keys, &[1; 16], &wrapped).unwrap();
        assert_eq!(opened.expose(), file_key.expose());
        assert_eq!(
            unwrap_file_key(&keys, &[2; 16], &wrapped).err(),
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
}
