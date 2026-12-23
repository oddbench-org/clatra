//! A request to be invited: the public keys of somebody who is not a member
//! yet, left in the storage folder for a member to see.
//!
//! Whoever can write to the folder can leave one, so nothing in it is
//! trusted. The signature only shows that the one who left it has the private
//! key, and binds the keys to this storage. Whose keys they are, a member
//! learns by comparing the fingerprint over another channel.

use data_encoding::HEXLOWER;

use crate::{
    cbor::{Reader, Writer},
    fingerprint::{FINGERPRINT_LEN, fingerprint_bytes},
    header::{SIGNATURE_LEN, VerifyingKey},
    slots::{Identity, KemPublicKey, member_id},
    types::FormatError,
};

const LABEL_SIGN_REQUEST: &str = "clatra/v1/sign-request";
const VERSION: u16 = 1;
/// All but the signature.
const SIGNED_FIELDS: usize = 6;

/// A request is read before anything in it is checked, and anybody can leave
/// one.
pub const MAX_REQUEST_LEN: usize = 8192;
/// Bytes of UTF-8.
pub const MAX_REQUEST_NAME_LEN: usize = 64;
/// A reader shows no more requests than this, so that leaving many of them
/// does not bury the real one in a list nobody reads to the end.
pub const MAX_REQUESTS_SHOWN: usize = 64;
/// Of the file name: the first half of the member id in hex.
pub const REQUEST_STEM_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub vault_id: [u8; 16],
    pub verifying_key: VerifyingKey,
    pub kem_public: KemPublicKey,
    /// By the clock of the one who asks. It only orders the requests of one
    /// person and is not trusted.
    pub created_ms: u64,
    /// What the one who asks calls themselves. Nothing vouches for it: show
    /// it as unverified, with control characters escaped.
    pub name: Option<String>,
    pub signature: Vec<u8>,
}

impl Request {
    /// `Malformed` if the name is empty or too long.
    pub fn new(
        vault_id: [u8; 16],
        identity: &Identity,
        created_ms: u64,
        name: Option<&str>,
    ) -> Result<Request, FormatError> {
        let mut request = Request {
            vault_id,
            verifying_key: identity.signing.verifying_key(),
            kem_public: identity.kem.public_key(),
            created_ms,
            name: name.map(str::to_string),
            signature: Vec::new(),
        };
        request.check_name()?;
        let message = request.signed_fields(SIGNED_FIELDS).finish();
        request.signature = identity.signing.sign(LABEL_SIGN_REQUEST, &message);
        Ok(request)
    }

    fn check_name(&self) -> Result<(), FormatError> {
        match &self.name {
            // No name is written as none, so that there is one encoding.
            Some(name) if name.is_empty() || name.len() > MAX_REQUEST_NAME_LEN => {
                Err(FormatError::Malformed)
            }
            _ => Ok(()),
        }
    }

    /// The beginning of an array of `len` fields: the signed ones.
    fn signed_fields(&self, len: usize) -> Writer {
        let mut w = Writer::default();
        w.array(len)
            .uint(VERSION)
            .bytes(&self.vault_id)
            .bytes(&self.verifying_key.encode())
            .bytes(&self.kem_public.encode())
            .uint(self.created_ms)
            .optional(self.name.as_deref(), Writer::text);
        w
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = self.signed_fields(SIGNED_FIELDS + 1);
        w.bytes(&self.signature).finish()
    }

    /// Checks the form and the signature. Whether the request is for this
    /// storage and under its own name, [`open_request`] checks.
    pub fn decode(bytes: &[u8]) -> Result<Request, FormatError> {
        let request = Request::parse(bytes)?;
        request.verify()?;
        Ok(request)
    }

    /// The form only.
    fn parse(bytes: &[u8]) -> Result<Request, FormatError> {
        if bytes.len() > MAX_REQUEST_LEN {
            return Err(FormatError::TooLarge);
        }
        let mut f = Reader::new(bytes);
        let fields = f.array()?;
        // It has no version at all.
        if fields == 0 {
            return Err(FormatError::Malformed);
        }
        let version = f.uint()?;
        if version != VERSION {
            return Err(FormatError::UnknownVersion(version));
        }
        // Only now: another version can have another number of them.
        if fields != SIGNED_FIELDS + 1 {
            return Err(FormatError::Malformed);
        }
        let request = Request {
            vault_id: *f.fixed()?,
            verifying_key: VerifyingKey::decode(f.bytes()?)?,
            kem_public: KemPublicKey::decode(f.bytes()?)?,
            created_ms: f.uint()?,
            name: f.optional(Reader::text)?.map(String::from),
            signature: f.bytes()?.to_vec(),
        };
        f.end()?;
        request.check_name()?;
        if request.signature.len() != SIGNATURE_LEN {
            return Err(FormatError::Malformed);
        }
        Ok(request)
    }

    fn verify(&self) -> Result<(), FormatError> {
        let message = self.signed_fields(SIGNED_FIELDS).finish();
        let key = &self.verifying_key;
        key.verify(LABEL_SIGN_REQUEST, &message, &self.signature)
    }

    /// The id the one who asks will have as a member.
    pub fn member_id(&self) -> [u8; 32] {
        member_id(&self.verifying_key, &self.kem_public)
    }

    /// The name of the file without its extension.
    pub fn stem(&self) -> String {
        HEXLOWER.encode(&self.member_id()[..REQUEST_STEM_LEN / 2])
    }

    /// What a member compares before approving.
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        fingerprint_bytes(&self.kem_public, &self.verifying_key)
    }
}

/// Reads a request found in the folder of the storage `vault_id` in a file
/// named `stem`. Any error means that the file is skipped: it is not a
/// request, or not one for this storage, or it was put under the name of
/// another.
pub fn open_request(bytes: &[u8], vault_id: &[u8; 16], stem: &str) -> Result<Request, FormatError> {
    let request = Request::parse(bytes)?;
    // A request left in another storage and copied here was not made for
    // this one. The name is taken from the content: under another name a
    // file could hide a request or stand in the place of one. Both before
    // the signature, which costs much more to check than a stray file is
    // worth.
    if request.vault_id != *vault_id || request.stem() != stem {
        return Err(FormatError::AuthFailed);
    }
    request.verify()?;
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Secret;

    fn identity(n: u8) -> Identity {
        Identity::from_seed(&Secret::from_bytes([n; 96]))
    }

    #[test]
    fn request_is_read_back() {
        for name in [None, Some("Anna"), Some(&*"я".repeat(32))] {
            let request = Request::new([7; 16], &identity(1), 1_800_000_000_000, name).unwrap();
            let bytes = request.encode();
            assert!(bytes.len() < MAX_REQUEST_LEN);
            assert_eq!(Request::decode(&bytes), Ok(request.clone()));
            let stem = request.stem();
            assert_eq!(stem.len(), REQUEST_STEM_LEN);
            assert_eq!(open_request(&bytes, &[7; 16], &stem), Ok(request.clone()));
            assert_eq!(request.member_id(), identity(1).id());
            assert_eq!(request.name.as_deref(), name);
        }
    }

    #[test]
    fn name_has_limits() {
        let me = identity(1);
        let new = |name: &str| Request::new([7; 16], &me, 0, Some(name)).map(drop);
        assert!(new(&"a".repeat(MAX_REQUEST_NAME_LEN)).is_ok());
        assert_eq!(
            new(&"a".repeat(MAX_REQUEST_NAME_LEN + 1)),
            Err(FormatError::Malformed)
        );
        assert_eq!(new(&"я".repeat(33)), Err(FormatError::Malformed));
        assert_eq!(new(""), Err(FormatError::Malformed));
    }

    #[test]
    fn request_of_another_place_is_skipped() {
        let request = Request::new([7; 16], &identity(1), 5, None).unwrap();
        let (bytes, stem) = (request.encode(), request.stem());
        let other = Request::new([7; 16], &identity(2), 5, None).unwrap();
        let open = |vault_id, stem: &str| open_request(&bytes, vault_id, stem);
        assert_eq!(open(&[8; 16], &stem), Err(FormatError::AuthFailed));
        assert_eq!(open(&[7; 16], &other.stem()), Err(FormatError::AuthFailed));
        assert_eq!(
            open(&[7; 16], &stem.to_uppercase()),
            Err(FormatError::AuthFailed)
        );
        assert_eq!(
            open(&[7; 16], &HEXLOWER.encode(&request.member_id())),
            Err(FormatError::AuthFailed)
        );
    }

    #[test]
    fn place_is_checked_before_the_signature() {
        let mut request = Request::new([7; 16], &identity(1), 5, None).unwrap();
        let stem = request.stem();
        request.signature[0] ^= 1;
        let bytes = request.encode();
        assert_eq!(
            open_request(&bytes, &[7; 16], &stem),
            Err(FormatError::BadSignature)
        );
        assert_eq!(
            open_request(&bytes, &[8; 16], &stem),
            Err(FormatError::AuthFailed)
        );
        assert_eq!(
            open_request(&bytes, &[7; 16], "other"),
            Err(FormatError::AuthFailed)
        );
    }

    #[test]
    fn changed_request_is_rejected() {
        let request = Request::new([7; 16], &identity(1), 5, Some("Anna")).unwrap();
        let other = Request::new([7; 16], &identity(2), 5, Some("Anna")).unwrap();
        let changed = [
            Request {
                vault_id: [8; 16],
                ..request.clone()
            },
            Request {
                created_ms: 6,
                ..request.clone()
            },
            Request {
                name: None,
                ..request.clone()
            },
            Request {
                name: Some("Anne".into()),
                ..request.clone()
            },
            // The keys of one with the proof of another.
            Request {
                signature: other.signature.clone(),
                ..request.clone()
            },
            Request {
                kem_public: other.kem_public.clone(),
                ..request.clone()
            },
            Request {
                verifying_key: other.verifying_key.clone(),
                ..request.clone()
            },
        ];
        for changed in changed {
            assert_eq!(
                Request::decode(&changed.encode()),
                Err(FormatError::BadSignature)
            );
        }
        // A signature made for something else does not serve.
        let message = request.signed_fields(SIGNED_FIELDS).finish();
        let signature = identity(1).signing.sign("clatra/v1/sign-config", &message);
        let relabelled = Request {
            signature,
            ..request.clone()
        };
        assert_eq!(
            Request::decode(&relabelled.encode()),
            Err(FormatError::BadSignature)
        );

        let short = Request {
            signature: vec![0; SIGNATURE_LEN - 1],
            ..request.clone()
        };
        assert_eq!(
            Request::decode(&short.encode()),
            Err(FormatError::Malformed)
        );
        let mut long = request.encode();
        long.resize(MAX_REQUEST_LEN + 1, 0);
        assert_eq!(Request::decode(&long), Err(FormatError::TooLarge));
        long.truncate(MAX_REQUEST_LEN);
        assert_eq!(Request::decode(&long), Err(FormatError::Malformed));
    }
}
