//! Content block encryption.

use crate::{
    aead,
    types::{Entropy, FormatError, Secret, fill_random},
};

/// Plaintext bytes in every block but the last.
pub const BLOCK_SIZE: usize = 65_536;

/// Returns `nonce || ciphertext || tag` under a fresh random nonce.
pub fn seal_block(
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    index: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    seal_block_with(file_key, file_id, index, plaintext, &mut fill_random)
}

pub(crate) fn seal_block_with(
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    index: u64,
    plaintext: &[u8],
    rng: Entropy<'_>,
) -> Vec<u8> {
    aead::seal_with(file_key, &block_aad(file_id, index), plaintext, rng)
}

pub fn open_block(
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    index: u64,
    sealed: &[u8],
) -> Result<Vec<u8>, FormatError> {
    aead::open(file_key, &block_aad(file_id, index), sealed)
}

fn block_aad(file_id: &[u8; 16], index: u64) -> Vec<u8> {
    [&file_id[..], &index.to_be_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: [u8; 16] = [2; 16];

    fn key() -> Secret<32> {
        Secret::from_bytes([1; 32])
    }

    #[test]
    fn roundtrip() {
        for len in [0, 1, BLOCK_SIZE] {
            let data = vec![0xab; len];
            let sealed = seal_block(&key(), &FILE, 4, &data);
            assert_eq!(sealed.len(), 24 + len + 16);
            assert!(open_block(&key(), &FILE, 4, &sealed) == Ok(data));
        }
    }

    #[test]
    fn wrong_index_fails() {
        let sealed = seal_block(&key(), &FILE, 4, b"data");
        assert_eq!(
            open_block(&key(), &FILE, 5, &sealed),
            Err(FormatError::AuthFailed)
        );
    }

    #[test]
    fn wrong_file_id_fails() {
        let sealed = seal_block(&key(), &FILE, 4, b"data");
        assert_eq!(
            open_block(&key(), &[9; 16], 4, &sealed),
            Err(FormatError::AuthFailed)
        );
    }

    #[test]
    fn two_seals_differ() {
        assert_ne!(
            seal_block(&key(), &FILE, 0, b"same"),
            seal_block(&key(), &FILE, 0, b"same")
        );
    }

    #[test]
    fn short_input_is_truncated() {
        let short = vec![0; 24 + 15];
        assert_eq!(
            open_block(&key(), &FILE, 0, &short),
            Err(FormatError::Truncated)
        );
    }
}
