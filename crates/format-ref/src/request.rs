//! Invitation requests: the public keys of somebody who asks to be added,
//! signed with their own key.
//!
//! Written from the specification, field by field, to check the core against.

use ciborium::Value;
use data_encoding::HEXLOWER;

use crate::{
    cbor,
    fingerprint::{FINGERPRINT_LEN, fingerprint_bytes},
    header::VerifyingKey,
    slots::{Identity, KemPublicKey, member_id},
    types::FormatError,
};

pub const MAX_REQUEST_LEN: usize = 8192;
pub const MAX_REQUEST_NAME_LEN: usize = 64;
const SIGNATURE_LEN: usize = 3309 + 64;

#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub vault_id: [u8; 16],
    pub verifying_key: VerifyingKey,
    pub kem_public: KemPublicKey,
    pub created_ms: u64,
    pub name: Option<String>,
    pub signature: Vec<u8>,
}

/// Fields 0–5: what is signed.
fn signed(
    vault_id: &[u8; 16],
    verifying_key: &[u8],
    kem_public: &[u8],
    created_ms: u64,
    name: Option<&str>,
) -> Vec<Value> {
    vec![
        Value::Integer(1.into()),
        Value::Bytes(vault_id.to_vec()),
        Value::Bytes(verifying_key.to_vec()),
        Value::Bytes(kem_public.to_vec()),
        Value::Integer(created_ms.into()),
        name.map_or(Value::Null, |name| Value::Text(name.into())),
    ]
}

impl Request {
    pub fn new(
        vault_id: [u8; 16],
        identity: &Identity,
        created_ms: u64,
        name: Option<&str>,
    ) -> Result<Request, FormatError> {
        if name.is_some_and(|name| name.is_empty() || name.len() > MAX_REQUEST_NAME_LEN) {
            return Err(FormatError::Malformed);
        }
        let verifying_key = identity.signing.verifying_key();
        let kem_public = identity.kem.public_key();
        let fields = signed(
            &vault_id,
            &verifying_key.encode(),
            &kem_public.encode(),
            created_ms,
            name,
        );
        let signature = identity
            .signing
            .sign("clatra/v1/sign-request", &cbor::encode(fields));
        Ok(Request {
            vault_id,
            verifying_key,
            kem_public,
            created_ms,
            name: name.map(str::to_string),
            signature,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut fields = signed(
            &self.vault_id,
            &self.verifying_key.encode(),
            &self.kem_public.encode(),
            self.created_ms,
            self.name.as_deref(),
        );
        fields.push(Value::Bytes(self.signature.clone()));
        cbor::encode(fields)
    }

    pub fn decode(bytes: &[u8]) -> Result<Request, FormatError> {
        let request = Request::parse(bytes)?;
        request.verify()?;
        Ok(request)
    }

    fn verify(&self) -> Result<(), FormatError> {
        let message = cbor::encode(signed(
            &self.vault_id,
            &self.verifying_key.encode(),
            &self.kem_public.encode(),
            self.created_ms,
            self.name.as_deref(),
        ));
        self.verifying_key
            .verify("clatra/v1/sign-request", &message, &self.signature)
    }

    /// Everything but the signature.
    fn parse(bytes: &[u8]) -> Result<Request, FormatError> {
        if bytes.len() > MAX_REQUEST_LEN {
            return Err(FormatError::TooLarge);
        }
        let mut fields = cbor::decode(bytes)?;
        let version: u16 = fields.int()?;
        if version != 1 {
            return Err(FormatError::UnknownVersion(version));
        }
        let vault_id: [u8; 16] = fields.array()?;
        let verifying_key = fields.bytes()?;
        let kem_public = fields.bytes()?;
        let created_ms: u64 = fields.int()?;
        let name = fields.optional_text()?;
        let signature = fields.bytes()?;
        fields.finish()?;

        let key = VerifyingKey::decode(&verifying_key)?;
        let kem = KemPublicKey::decode(&kem_public)?;
        if let Some(name) = &name
            && (name.is_empty() || name.len() > MAX_REQUEST_NAME_LEN)
        {
            return Err(FormatError::Malformed);
        }
        if signature.len() != SIGNATURE_LEN {
            return Err(FormatError::Malformed);
        }
        Ok(Request {
            vault_id,
            verifying_key: key,
            kem_public: kem,
            created_ms,
            name,
            signature,
        })
    }

    pub fn member_id(&self) -> [u8; 32] {
        member_id(&self.verifying_key, &self.kem_public)
    }

    /// The name of the file without `.clq`.
    pub fn stem(&self) -> String {
        HEXLOWER.encode(&self.member_id()[..16])
    }

    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        fingerprint_bytes(&self.kem_public, &self.verifying_key)
    }
}

/// Every reason to skip a file found among the requests of a storage.
pub fn open_request(bytes: &[u8], vault_id: &[u8; 16], stem: &str) -> Result<Request, FormatError> {
    let request = Request::parse(bytes)?;
    // The place is checked first: it is cheap, and the signature is not.
    if &request.vault_id != vault_id {
        return Err(FormatError::AuthFailed);
    }
    if request.stem() != stem {
        return Err(FormatError::AuthFailed);
    }
    request.verify()?;
    Ok(request)
}
