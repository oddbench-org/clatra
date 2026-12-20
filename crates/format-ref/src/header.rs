//! Block hash tree, file header and hybrid signatures.
//!
//! The header and its signature are stored apart from the blocks, so signing a
//! file again never changes the file that holds its content.

use ed25519_dalek::Signer as _;
use ml_dsa::{Keypair as _, MlDsa65, Verifier as _};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    aead,
    blocks::BLOCK_SIZE,
    cbor,
    keys::{EpochKeys, unwrap_secret, wrap_key_with},
    types::{Entropy, FormatError, Secret, Suite, fill_random},
};

const LABEL_SIGN_FILE: &str = "clatra/v1/sign-file";
const LABEL_FILE_KEY: &str = "clatra/v1/file-key";
const LABEL_FILE_META: &str = "clatra/v1/file-meta";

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
    /// SHA-256 of [`VerifyingKey::encode`].
    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    pub fn encode(&self) -> Vec<u8> {
        [&self.ml_dsa.encode()[..], self.ed25519.as_bytes()].concat()
    }

    pub fn decode(bytes: &[u8]) -> Result<VerifyingKey, FormatError> {
        if bytes.len() != VERIFYING_KEY_LEN {
            return Err(FormatError::Malformed);
        }
        let (ml, ed) = bytes.split_at(ML_DSA_PUBLIC_LEN);
        let ed = ed.try_into().expect("length checked");
        Ok(VerifyingKey {
            ml_dsa: ml_dsa::VerifyingKey::decode(ml.try_into().expect("length checked")),
            ed25519: ed25519_dalek::VerifyingKey::from_bytes(ed)
                .map_err(|_| FormatError::Malformed)?,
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
    pub suite: Suite,
    pub epoch: u32,
    pub file_id: [u8; 16],
    pub parent_dir_id: [u8; 16],
    /// SHA-256 of the full encrypted name, before shortening.
    pub enc_name_hash: [u8; 32],
    /// Grows with every change of the file; protects against rollback.
    pub version: u64,
    /// Length of the content stream, including padding. The true size is in
    /// `meta_enc`.
    pub plain_len: u64,
    /// Encryptions made under the file key, see [`crate::blocks::WriteCounter`].
    pub key_writes: u64,
    /// Encrypted [`FileMeta`].
    pub meta_enc: Vec<u8>,
    pub wrapped_file_key: Vec<u8>,
    pub merkle_root: [u8; 32],
    /// [`VerifyingKey::id`] of the member who signed the header.
    pub signer: [u8; 32],
}

impl FileHeader {
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(vec![
            self.suite.id().into(),
            self.epoch.into(),
            cbor::bytes(&self.file_id),
            cbor::bytes(&self.parent_dir_id),
            cbor::bytes(&self.enc_name_hash),
            self.version.into(),
            self.plain_len.into(),
            self.key_writes.into(),
            cbor::bytes(&self.meta_enc),
            cbor::bytes(&self.wrapped_file_key),
            cbor::bytes(&self.merkle_root),
            cbor::bytes(&self.signer),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<FileHeader, FormatError> {
        let mut f = cbor::decode(bytes)?;
        let header = FileHeader {
            suite: Suite::from_id(f.int()?)?,
            epoch: f.int()?,
            file_id: f.array()?,
            parent_dir_id: f.array()?,
            enc_name_hash: f.array()?,
            version: f.int()?,
            plain_len: f.int()?,
            key_writes: f.int()?,
            meta_enc: f.bytes()?,
            wrapped_file_key: f.bytes()?,
            merkle_root: f.array()?,
            signer: f.array()?,
        };
        f.finish()?;
        Ok(header)
    }
}

pub fn sign_header(h: &FileHeader, sk: &SigningKey) -> Vec<u8> {
    sk.sign(LABEL_SIGN_FILE, &h.encode())
}

pub fn verify_header(h: &FileHeader, sig: &[u8], vk: &VerifyingKey) -> Result<(), FormatError> {
    if h.signer != vk.id() {
        return Err(FormatError::BadSignature);
    }
    vk.verify(LABEL_SIGN_FILE, &h.encode(), sig)
}

/// Compares the signed length with the number of blocks actually present.
pub fn check_length(h: &FileHeader, block_count: u64) -> Result<(), FormatError> {
    if h.plain_len.div_ceil(BLOCK_SIZE as u64) != block_count {
        return Err(FormatError::Truncated);
    }
    Ok(())
}

pub fn wrap_file_key(
    keys: &EpochKeys,
    suite: Suite,
    file_id: &[u8; 16],
    file_key: &Secret<32>,
) -> Vec<u8> {
    wrap_file_key_with(keys, suite, file_id, file_key, &mut fill_random)
}

pub(crate) fn wrap_file_key_with(
    keys: &EpochKeys,
    suite: Suite,
    file_id: &[u8; 16],
    file_key: &Secret<32>,
    rng: Entropy<'_>,
) -> Vec<u8> {
    let aad = [LABEL_FILE_KEY.as_bytes(), file_id].concat();
    wrap_key_with(&keys.file_wrap, suite, &aad, file_key.expose(), rng)
}

pub fn unwrap_file_key(
    keys: &EpochKeys,
    suite: Suite,
    file_id: &[u8; 16],
    wrapped: &[u8],
) -> Result<Secret<32>, FormatError> {
    let aad = [LABEL_FILE_KEY.as_bytes(), file_id].concat();
    unwrap_secret(&keys.file_wrap, suite, &aad, wrapped)
}

/// Metadata hidden from the storage provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileMeta {
    /// True content size, without padding.
    pub size: u64,
    /// Modification time, milliseconds since the Unix epoch.
    pub mtime_ms: i64,
}

/// Encrypts under the file key, so it counts as one [`WriteCounter`] write.
///
/// [`WriteCounter`]: crate::blocks::WriteCounter
pub fn seal_meta(
    suite: Suite,
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    meta: &FileMeta,
) -> Vec<u8> {
    seal_meta_with(suite, file_key, file_id, meta, &mut fill_random)
}

pub(crate) fn seal_meta_with(
    suite: Suite,
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    meta: &FileMeta,
    rng: Entropy<'_>,
) -> Vec<u8> {
    let aad = [LABEL_FILE_META.as_bytes(), file_id].concat();
    let plain = [meta.size.to_be_bytes(), meta.mtime_ms.to_be_bytes()].concat();
    aead::seal(suite, file_key, &aad, &plain, rng)
}

pub fn open_meta(
    suite: Suite,
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    sealed: &[u8],
) -> Result<FileMeta, FormatError> {
    let aad = [LABEL_FILE_META.as_bytes(), file_id].concat();
    let plain = aead::open(suite, file_key, &aad, sealed)?;
    let plain: [u8; 16] = plain.try_into().map_err(|_| FormatError::Malformed)?;
    let (size, mtime) = plain.split_at(8);
    Ok(FileMeta {
        size: u64::from_be_bytes(size.try_into().expect("8 bytes")),
        mtime_ms: i64::from_be_bytes(mtime.try_into().expect("8 bytes")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::seal_block;

    const SUITE: Suite = Suite::Aes256Gcm;

    fn header(signer: &VerifyingKey) -> FileHeader {
        FileHeader {
            suite: SUITE,
            epoch: 0,
            file_id: [1; 16],
            parent_dir_id: [2; 16],
            enc_name_hash: [3; 32],
            version: 1,
            plain_len: 0,
            key_writes: 0,
            meta_enc: vec![4; 8],
            wrapped_file_key: vec![5; 60],
            merkle_root: merkle_root(&[]),
            signer: signer.id(),
        }
    }

    fn leaves(n: u64) -> Vec<[u8; 32]> {
        let key = Secret::from_bytes([1; 32]);
        (0..n)
            .map(|i| leaf_hash(&seal_block(SUITE, &key, &[1; 16], i, b"data")))
            .collect()
    }

    #[test]
    fn empty_file() {
        let empty: [u8; 32] = Sha256::digest(b"").into();
        assert_eq!(merkle_root(&[]), empty);
        let (sk, vk) = SigningKey::generate();
        let h = header(&vk);
        assert_eq!(verify_header(&h, &sign_header(&h, &sk), &vk), Ok(()));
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
        let (_, vk) = SigningKey::generate();
        let mut h = header(&vk);
        h.plain_len = 65_536;
        assert_eq!(check_length(&h, 0), Err(FormatError::Truncated));
    }

    #[test]
    fn boundary_exact() {
        let (_, vk) = SigningKey::generate();
        let mut h = header(&vk);
        h.plain_len = 65_536;
        assert_eq!(check_length(&h, 1), Ok(()));
        assert_eq!(check_length(&h, 2), Err(FormatError::Truncated));
        h.plain_len = 65_537;
        assert_eq!(check_length(&h, 2), Ok(()));
    }

    #[test]
    fn hybrid_needs_both() {
        let (sk, vk) = SigningKey::generate();
        let h = header(&vk);
        let sig = sign_header(&h, &sk);
        assert_eq!(sig.len(), SIGNATURE_LEN);
        for i in [0, SIGNATURE_LEN - 64] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert_eq!(verify_header(&h, &bad, &vk), Err(FormatError::BadSignature));
        }
        assert_eq!(
            verify_header(&h, &sig[..SIGNATURE_LEN - 64], &vk),
            Err(FormatError::BadSignature)
        );
    }

    #[test]
    fn rename_changes_signature() {
        let (sk, vk) = SigningKey::generate();
        let mut h = header(&vk);
        let sig = sign_header(&h, &sk);
        h.enc_name_hash[0] ^= 1;
        assert_eq!(verify_header(&h, &sig, &vk), Err(FormatError::BadSignature));
    }

    #[test]
    fn rollback_field() {
        let (sk, vk) = SigningKey::generate();
        let mut h = header(&vk);
        let sig = sign_header(&h, &sk);
        h.version = 2;
        assert_eq!(verify_header(&h, &sig, &vk), Err(FormatError::BadSignature));
    }

    #[test]
    fn signer_field_must_match_key() {
        let (sk, vk) = SigningKey::generate();
        let mut h = header(&vk);
        h.signer = [0; 32];
        let sig = sign_header(&h, &sk);
        assert_eq!(verify_header(&h, &sig, &vk), Err(FormatError::BadSignature));
    }

    #[test]
    fn header_encoding_roundtrip() {
        let (_, vk) = SigningKey::generate();
        let h = header(&vk);
        assert_eq!(FileHeader::decode(&h.encode()), Ok(h));
    }

    #[test]
    fn file_key_is_bound_to_file() {
        let keys = crate::keys::derive_epoch_keys(&Secret::from_bytes([1; 32]), &[0; 16], 0);
        let file_key = Secret::from_bytes([6; 32]);
        let wrapped = wrap_file_key(&keys, SUITE, &[1; 16], &file_key);
        let opened = unwrap_file_key(&keys, SUITE, &[1; 16], &wrapped).unwrap();
        assert_eq!(opened.expose(), file_key.expose());
        assert_eq!(
            unwrap_file_key(&keys, SUITE, &[2; 16], &wrapped).err(),
            Some(FormatError::AuthFailed)
        );
    }

    #[test]
    fn meta_roundtrip() {
        let key = Secret::from_bytes([6; 32]);
        let meta = FileMeta {
            size: 10,
            mtime_ms: -5,
        };
        let sealed = seal_meta(SUITE, &key, &[1; 16], &meta);
        assert_eq!(open_meta(SUITE, &key, &[1; 16], &sealed), Ok(meta));
        assert_eq!(
            open_meta(SUITE, &key, &[2; 16], &sealed),
            Err(FormatError::AuthFailed)
        );
    }
}
