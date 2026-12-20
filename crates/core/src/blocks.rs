//! Content block encryption.

use crate::{
    aead,
    types::{FormatError, Secret, Suite},
};

/// Plaintext bytes in every block but the last.
pub const BLOCK_SIZE: usize = 65_536;

/// Block encryptions allowed under one AES-256-GCM file key.
const GCM_WRITE_LIMIT: u64 = 1 << 32;

/// Stored length of a block with this many plaintext bytes.
pub fn sealed_block_len(suite: Suite, plain_len: usize) -> usize {
    aead::sealed_len(suite, plain_len)
}

/// Returns `nonce || ciphertext || tag` under a fresh random nonce.
pub fn seal_block(
    suite: Suite,
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    index: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    aead::seal(suite, file_key, &block_aad(file_id, index), plaintext)
}

pub fn open_block(
    suite: Suite,
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    index: u64,
    sealed: &[u8],
) -> Result<Vec<u8>, FormatError> {
    aead::open(suite, file_key, &block_aad(file_id, index), sealed)
}

fn block_aad(file_id: &[u8; 16], index: u64) -> Vec<u8> {
    [&file_id[..], &index.to_be_bytes()].concat()
}

/// Counts block encryptions under one file key. The count outlives a session,
/// so it is stored in the file header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteCounter(u64);

impl WriteCounter {
    pub fn new(writes: u64) -> Self {
        WriteCounter(writes)
    }

    pub fn get(self) -> u64 {
        self.0
    }

    /// Whether the key allows this many more encryptions.
    pub(crate) fn allows(self, suite: Suite, more: u64) -> bool {
        let total = self.0.checked_add(more);
        total.is_some_and(|t| suite != Suite::Aes256Gcm || t <= GCM_WRITE_LIMIT)
    }

    /// Call before each block encryption. On `KeyLimitReached` the file must
    /// be re-encrypted under a new file key.
    pub fn bump(&mut self, suite: Suite) -> Result<(), FormatError> {
        if suite == Suite::Aes256Gcm && self.0 >= GCM_WRITE_LIMIT {
            return Err(FormatError::KeyLimitReached);
        }
        self.0 = self.0.checked_add(1).ok_or(FormatError::KeyLimitReached)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUITES: [Suite; 2] = [Suite::Aes256Gcm, Suite::XChaCha20Poly1305];
    const FILE: [u8; 16] = [2; 16];

    fn key() -> Secret<32> {
        Secret::from_bytes([1; 32])
    }

    #[test]
    fn roundtrip() {
        for suite in SUITES {
            for len in [0, 1, BLOCK_SIZE] {
                let data = vec![0xab; len];
                let sealed = seal_block(suite, &key(), &FILE, 4, &data);
                assert_eq!(sealed.len(), suite.nonce_len() + len + 16);
                assert!(open_block(suite, &key(), &FILE, 4, &sealed) == Ok(data));
            }
        }
    }

    #[test]
    fn wrong_index_fails() {
        for suite in SUITES {
            let sealed = seal_block(suite, &key(), &FILE, 4, b"data");
            assert_eq!(
                open_block(suite, &key(), &FILE, 5, &sealed),
                Err(FormatError::AuthFailed)
            );
        }
    }

    #[test]
    fn wrong_file_id_fails() {
        for suite in SUITES {
            let sealed = seal_block(suite, &key(), &FILE, 4, b"data");
            assert_eq!(
                open_block(suite, &key(), &[9; 16], 4, &sealed),
                Err(FormatError::AuthFailed)
            );
        }
    }

    #[test]
    fn two_seals_differ() {
        for suite in SUITES {
            assert_ne!(
                seal_block(suite, &key(), &FILE, 0, b"same"),
                seal_block(suite, &key(), &FILE, 0, b"same")
            );
        }
    }

    #[test]
    fn short_input_is_truncated() {
        for suite in SUITES {
            let short = vec![0; suite.nonce_len() + 15];
            assert_eq!(
                open_block(suite, &key(), &FILE, 0, &short),
                Err(FormatError::Truncated)
            );
        }
    }

    #[test]
    fn gcm_key_limit() {
        let mut last = WriteCounter(u64::from(u32::MAX));
        assert_eq!(last.bump(Suite::Aes256Gcm), Ok(()));
        assert_eq!(
            last.bump(Suite::Aes256Gcm),
            Err(FormatError::KeyLimitReached)
        );
        let mut over = WriteCounter(u64::from(u32::MAX) + 1);
        assert_eq!(over.bump(Suite::XChaCha20Poly1305), Ok(()));
    }
}
