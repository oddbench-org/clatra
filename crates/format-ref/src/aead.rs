//! XChaCha20-Poly1305. Sealed layout: `nonce || ciphertext || tag`.

use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};

use crate::types::{Entropy, FormatError, Secret, fill_random};

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

pub(crate) const fn sealed_len(plain_len: usize) -> usize {
    NONCE_LEN + plain_len + TAG_LEN
}

/// Returns `nonce || ciphertext || tag` under a fresh random nonce.
pub fn seal(key: &Secret<32>, aad: &[u8], msg: &[u8]) -> Vec<u8> {
    seal_with(key, aad, msg, &mut fill_random)
}

pub(crate) fn seal_with(key: &Secret<32>, aad: &[u8], msg: &[u8], rng: Entropy<'_>) -> Vec<u8> {
    let mut nonce = [0; NONCE_LEN];
    rng(&mut nonce);
    let sealed = XChaCha20Poly1305::new(key.expose().into())
        .encrypt((&nonce).into(), Payload { msg, aad })
        .expect("message length is far below the AEAD limit");
    [&nonce[..], &sealed].concat()
}

/// What is returned may be a key: the caller has to wipe it then.
pub fn open(key: &Secret<32>, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, FormatError> {
    if sealed.len() < sealed_len(0) {
        return Err(FormatError::Truncated);
    }
    let (nonce, msg) = sealed.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.expose().into())
        .decrypt(
            nonce.try_into().expect("nonce length"),
            Payload { msg, aad },
        )
        .map_err(|_| FormatError::AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Secret<32> {
        Secret::from_bytes([1; 32])
    }

    #[test]
    fn roundtrip() {
        let sealed = seal(&key(), b"aad", &[9; 32]);
        assert_eq!(sealed.len(), 24 + 32 + 16);
        assert_eq!(open(&key(), b"aad", &sealed), Ok(vec![9; 32]));
    }

    #[test]
    fn wrong_aad_is_rejected() {
        let sealed = seal(&key(), b"aad", &[9; 32]);
        assert_eq!(
            open(&key(), b"other", &sealed),
            Err(FormatError::AuthFailed)
        );
    }

    #[test]
    fn short_input_is_truncated() {
        let short = [0; 24 + 15];
        assert_eq!(open(&key(), b"", &short), Err(FormatError::Truncated));
    }
}
