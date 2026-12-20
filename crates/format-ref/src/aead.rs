//! Suite-dispatching AEAD. Sealed layout: `nonce || ciphertext || tag`.

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use chacha20poly1305::XChaCha20Poly1305;

use crate::types::{FormatError, Secret, Suite, fill_random};

pub(crate) const TAG_LEN: usize = 16;

pub(crate) fn seal(suite: Suite, key: &Secret<32>, aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut nonce = [0; 24];
    let nonce = &mut nonce[..suite.nonce_len()];
    fill_random(nonce);
    seal_with_nonce(suite, key, nonce, aad, msg)
}

/// `nonce` must be unique per key; its length must be `suite.nonce_len()`.
pub(crate) fn seal_with_nonce(
    suite: Suite,
    key: &Secret<32>,
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    let payload = Payload { msg, aad };
    let sealed = match suite {
        Suite::Aes256Gcm => Aes256Gcm::new(key.expose().into())
            .encrypt(nonce.try_into().expect("nonce length"), payload),
        Suite::XChaCha20Poly1305 => XChaCha20Poly1305::new(key.expose().into())
            .encrypt(nonce.try_into().expect("nonce length"), payload),
    }
    .expect("message length is far below the AEAD limit");
    [nonce, &sealed].concat()
}

pub(crate) fn open(
    suite: Suite,
    key: &Secret<32>,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, FormatError> {
    if sealed.len() < suite.nonce_len() + TAG_LEN {
        return Err(FormatError::Truncated);
    }
    let (nonce, msg) = sealed.split_at(suite.nonce_len());
    let payload = Payload { msg, aad };
    match suite {
        Suite::Aes256Gcm => Aes256Gcm::new(key.expose().into())
            .decrypt(nonce.try_into().expect("nonce length"), payload),
        Suite::XChaCha20Poly1305 => XChaCha20Poly1305::new(key.expose().into())
            .decrypt(nonce.try_into().expect("nonce length"), payload),
    }
    .map_err(|_| FormatError::AuthFailed)
}
