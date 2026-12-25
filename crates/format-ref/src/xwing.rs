//! X-Wing put together from ML-KEM-768 and X25519, step by step as the
//! specification has it.
//!
//! Roots are wrapped with the crate `x-wing`. This gives the values in between for the
//! test vectors and checks that crate. Nothing here is wiped, so it is not for
//! keys that protect anything.

use ml_kem::{
    FromSeed as _, MlKem768,
    kem::{Decapsulate as _, KeyExport as _},
    ml_kem_768,
};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput as _, Shake256, Update as _, XofReader as _};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

use crate::types::FormatError;

const ML_KEM_PUBLIC_LEN: usize = 1184;
const ML_KEM_CT_LEN: usize = 1088;
pub const PUBLIC_KEY_LEN: usize = ML_KEM_PUBLIC_LEN + 32;
pub const KEM_CT_LEN: usize = ML_KEM_CT_LEN + 32;

/// `\.//^\`
const LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// What the private key, a seed of 32 bytes, stands for.
pub struct Expanded {
    /// `d || z`, from which ML-KEM-768 generates its keys.
    pub d_z: [u8; 64],
    pub sk_x: [u8; 32],
}

pub fn expand(seed: &[u8; 32]) -> Expanded {
    let mut shake = Shake256::default();
    shake.update(seed);
    let mut reader = shake.finalize_xof();
    let mut out = Expanded {
        d_z: [0; 64],
        sk_x: [0; 32],
    };
    reader.read(&mut out.d_z);
    reader.read(&mut out.sk_x);
    out
}

/// `pk_M || pk_X`
pub fn public_key(seed: &[u8; 32]) -> Vec<u8> {
    let Expanded { d_z, sk_x } = expand(seed);
    let (_, pk_m) = MlKem768::from_seed(&d_z.into());
    [&pk_m.to_bytes()[..], &x25519(sk_x, X25519_BASEPOINT_BYTES)].concat()
}

/// The shared secret with everything it is made of.
pub struct Exchange {
    pub ss_m: [u8; 32],
    pub ct_m: Vec<u8>,
    pub ss_x: [u8; 32],
    pub ct_x: [u8; 32],
    pub shared: [u8; 32],
}

impl Exchange {
    fn new(ss_m: [u8; 32], ct_m: &[u8], ss_x: [u8; 32], ct_x: [u8; 32], pk_x: &[u8]) -> Exchange {
        let shared = Sha3_256::new()
            .chain_update(ss_m)
            .chain_update(ss_x)
            .chain_update(ct_x)
            .chain_update(pk_x)
            .chain_update(LABEL)
            .finalize()
            .into();
        Exchange {
            ss_m,
            ct_m: ct_m.to_vec(),
            ss_x,
            ct_x,
            shared,
        }
    }

    /// `ct_M || ct_X`
    pub fn kem_ct(&self) -> Vec<u8> {
        [&self.ct_m[..], &self.ct_x].concat()
    }
}

/// `randomness` is 32 bytes for ML-KEM-768, then the private key `e` of X25519.
pub fn encapsulate(public_key: &[u8], randomness: &[u8; 64]) -> Result<Exchange, FormatError> {
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(FormatError::Malformed);
    }
    let (pk_m, pk_x) = public_key.split_at(ML_KEM_PUBLIC_LEN);
    let pk_m = pk_m.try_into().expect("length checked");
    let pk_m = ml_kem_768::EncapsulationKey::new(pk_m).map_err(|_| FormatError::Malformed)?;
    let (m, e) = randomness.split_at(32);
    let m: [u8; 32] = m.try_into().expect("half of 64 bytes");
    let e = e.try_into().expect("half of 64 bytes");
    let (ct_m, ss_m) = pk_m.encapsulate_deterministic(&m.into());
    let ct_x = x25519(e, X25519_BASEPOINT_BYTES);
    let ss_x = x25519(e, pk_x.try_into().expect("length checked"));
    Ok(Exchange::new(ss_m.into(), &ct_m, ss_x, ct_x, pk_x))
}

pub fn decapsulate(seed: &[u8; 32], kem_ct: &[u8; KEM_CT_LEN]) -> Exchange {
    let Expanded { d_z, sk_x } = expand(seed);
    let (sk_m, _) = MlKem768::from_seed(&d_z.into());
    let (ct_m, ct_x) = kem_ct.split_at(ML_KEM_CT_LEN);
    let ss_m = sk_m.decapsulate(ct_m.try_into().expect("length of the array"));
    let ct_x = ct_x.try_into().expect("length of the array");
    let pk_x = x25519(sk_x, X25519_BASEPOINT_BYTES);
    Exchange::new(ss_m.into(), ct_m, x25519(sk_x, ct_x), ct_x, &pk_x)
}
