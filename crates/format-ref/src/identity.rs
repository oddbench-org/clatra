//! The keys of one person: their identity, the public keys that belong to it,
//! and a root that is encrypted to them.

use sha2::{Digest, Sha256};
use x_wing::{Decapsulate, Decapsulator, KeyExport};
use zeroize::Zeroizing;

use crate::{
    aead::seal_with,
    header::{SigningKey, VerifyingKey},
    keys::{hkdf_sha512, unwrap_secret},
    types::{Entropy, FormatError, Secret},
};

pub(crate) const LABEL_ROOT: &str = "clatra/v1/slot-root";
pub(crate) const LABEL_MEMBER: &str = "clatra/v1/member";

/// X-Wing secret key.
pub struct KemSecretKey(x_wing::DecapsulationKey);

impl KemSecretKey {
    pub fn public_key(&self) -> KemPublicKey {
        KemPublicKey(self.0.encapsulation_key().clone())
    }
}

/// X-Wing public key.
#[derive(Clone, Debug, PartialEq)]
pub struct KemPublicKey(x_wing::EncapsulationKey);

impl KemPublicKey {
    pub fn encode(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// The library checks the ML-KEM half as FIPS 203, 7.2 says: every
    /// coefficient is below the modulus. The X25519 half may be any 32 bytes.
    pub fn decode(bytes: &[u8]) -> Result<KemPublicKey, FormatError> {
        x_wing::EncapsulationKey::try_from(bytes)
            .map(KemPublicKey)
            .map_err(|_| FormatError::Malformed)
    }
}

/// Long-term secret keys of one member.
pub struct Identity {
    pub signing: SigningKey,
    pub kem: KemSecretKey,
}

impl Identity {
    pub fn generate() -> Identity {
        Identity::from_seed(&Secret::random())
    }

    /// ML-DSA seed, Ed25519 seed and X-Wing seed, 32 bytes each.
    pub fn from_seed(seed: &Secret<96>) -> Identity {
        let (signing, kem) = seed.expose().split_at(64);
        let signing = Zeroizing::new(<[u8; 64]>::try_from(signing).expect("64 of 96 bytes"));
        let kem = Zeroizing::new(<[u8; 32]>::try_from(kem).expect("32 of 96 bytes"));
        Identity {
            signing: SigningKey::from_seed(&Secret::from_bytes(*signing)),
            kem: KemSecretKey((*kem).into()),
        }
    }

    pub fn id(&self) -> [u8; 32] {
        member_id(&self.signing.verifying_key(), &self.kem.public_key())
    }

    pub fn seed(&self) -> Secret<96> {
        let mut seed = Zeroizing::new([0; 96]);
        seed[..64].copy_from_slice(self.signing.seed().expose());
        seed[64..].copy_from_slice(self.kem.0.as_bytes());
        Secret::from_bytes(*seed)
    }
}

/// The root of a change, encrypted to the X-Wing key of one person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRoot {
    pub kem_ct: Vec<u8>,
    pub wrapped: Vec<u8>,
}

/// Identifies a member by both public keys, so that nobody can keep an id while
/// replacing one of the keys behind it.
pub fn member_id(vk: &VerifyingKey, kem: &KemPublicKey) -> [u8; 32] {
    Sha256::new()
        .chain_update(LABEL_MEMBER)
        .chain_update(vk.encode())
        .chain_update(kem.encode())
        .finalize()
        .into()
}

pub(crate) fn seal_root(pk: &KemPublicKey, root: &Secret<32>, rng: Entropy<'_>) -> SealedRoot {
    let mut randomness = Zeroizing::new([0; x_wing::ENCAPSULATION_RANDOMNESS_SIZE]);
    rng(&mut *randomness);
    let (ct, shared) = pk.0.encapsulate_deterministic((&*randomness).into());
    let shared = Zeroizing::new(shared);
    let kem_ct = ct.to_vec();
    let kek = root_kek(&shared[..], &kem_ct, pk);
    SealedRoot {
        wrapped: seal_with(&kek, LABEL_ROOT.as_bytes(), root.expose(), rng),
        kem_ct,
    }
}

pub(crate) fn open_root(sk: &KemSecretKey, sealed: &SealedRoot) -> Result<Secret<32>, FormatError> {
    let ct = sealed.kem_ct[..]
        .try_into()
        .map_err(|_| FormatError::Malformed)?;
    let shared = Zeroizing::new(sk.0.decapsulate(&ct));
    let kek = root_kek(&shared[..], &sealed.kem_ct, &sk.public_key());
    unwrap_secret(&kek, LABEL_ROOT.as_bytes(), &sealed.wrapped)
}

fn root_kek(shared: &[u8], kem_ct: &[u8], pk: &KemPublicKey) -> Secret<32> {
    let context = [Sha256::digest(kem_ct), Sha256::digest(pk.encode())].concat();
    hkdf_sha512(&[], shared, LABEL_ROOT, &context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::fill_random;

    #[test]
    fn identity_is_made_from_its_seeds() {
        let me = Identity::from_seed(&Secret::from_bytes([1; 96]));
        assert_eq!(me.id(), Identity::from_seed(&me.seed()).id());
        assert_ne!(me.id(), Identity::generate().id());
    }

    #[test]
    fn root_opens_only_for_the_one_it_is_for() {
        let (me, root) = (Identity::generate(), Secret::random());
        let sealed = seal_root(&me.kem.public_key(), &root, &mut fill_random);
        assert_eq!(open_root(&me.kem, &sealed).unwrap().expose(), root.expose());
        assert_eq!(
            open_root(&Identity::generate().kem, &sealed).err(),
            Some(FormatError::AuthFailed)
        );
    }
}
