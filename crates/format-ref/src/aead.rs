//! Suite-dispatching AEAD. Sealed layout: `nonce || ciphertext || tag`.

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use chacha20poly1305::XChaCha20Poly1305;

use crate::types::{Entropy, FormatError, Secret, Suite};

pub(crate) const TAG_LEN: usize = 16;

pub(crate) fn sealed_len(suite: Suite, plain_len: usize) -> usize {
    suite.nonce_len() + plain_len + TAG_LEN
}

pub(crate) fn seal(
    suite: Suite,
    key: &Secret<32>,
    aad: &[u8],
    msg: &[u8],
    rng: Entropy<'_>,
) -> Vec<u8> {
    let mut nonce = [0; 24];
    let nonce = &mut nonce[..suite.nonce_len()];
    rng(nonce);
    let nonce = &*nonce;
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
