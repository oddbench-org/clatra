//! Invitation requests in their new form: with the file that holds the ways to
//! sign in of the one who asks. Until the switch the storage uses the form in
//! [`crate::request`].
//!
//! Written from the specification, sentence by sentence, to check the core
//! against.

use ciborium::Value;
use data_encoding::HEXLOWER;

use crate::{
    cbor,
    change_set::PublicKeys,
    fingerprint::{FINGERPRINT_LEN, fingerprint_bytes},
    header::{SIGNATURE_LEN, VerifyingKey},
    slots::{Identity, KemPublicKey},
    types::FormatError,
    ways::WaysFile,
};

pub const MAX_INVITATION_REQUEST_LEN: usize = 32_768;
/// Longest display name in bytes of UTF-8.
pub const MAX_DISPLAY_NAME_LEN: usize = 64;

pub(crate) const LABEL_SIGN_REQUEST: &str = "clatra/v1/sign-request";

#[derive(Clone, Debug, PartialEq)]
pub struct InvitationRequest {
    pub vault_id: [u8; 16],
    pub keys: PublicKeys,
    /// Milliseconds since 1970 by the clock of the one who asks.
    pub created_ms: u64,
    pub name: Option<String>,
    /// The file with the ways to sign in of the one who asks.
    pub ways: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

impl InvitationRequest {
    pub fn new(
        identity: &Identity,
        vault_id: &[u8; 16],
        created_ms: u64,
        name: Option<&str>,
        ways: Option<&[u8]>,
    ) -> Result<InvitationRequest, FormatError> {
        let mut request = InvitationRequest {
            vault_id: *vault_id,
            keys: PublicKeys::of(identity),
            created_ms,
            name: name.map(str::to_string),
            ways: ways.map(<[u8]>::to_vec),
            signature: Vec::new(),
        };
        let message = cbor::encode(request.fields());
        request.signature = identity.signing.sign(LABEL_SIGN_REQUEST, &message);
        // Whatever is wrong with it is found by reading.
        read_invitation_request(&request.encode(), &request.stem(), vault_id)
    }

    /// Fields 0–6: what is signed.
    fn fields(&self) -> Vec<Value> {
        let name = self.name.as_deref();
        vec![
            1.into(),
            cbor::bytes(&self.vault_id),
            cbor::bytes(&self.keys.signing.encode()),
            cbor::bytes(&self.keys.kem.encode()),
            self.created_ms.into(),
            name.map_or(Value::Null, |name| Value::Text(name.into())),
            self.ways.as_deref().map_or(Value::Null, cbor::bytes),
        ]
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut fields = self.fields();
        fields.push(cbor::bytes(&self.signature));
        cbor::encode(fields)
    }

    /// The name of the file without `.clq`: the first 32 hex characters of the
    /// identifier.
    pub fn stem(&self) -> String {
        HEXLOWER.encode(&self.keys.id()[..16])
    }

    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        fingerprint_bytes(&self.keys.kem, &self.keys.signing)
    }
}

/// Reads the file `request/<stem>.clq` in the storage `vault_id`. An error is a
/// reason to skip it.
pub fn read_invitation_request(
    file: &[u8],
    stem: &str,
    vault_id: &[u8; 16],
) -> Result<InvitationRequest, FormatError> {
    if file.len() > MAX_INVITATION_REQUEST_LEN {
        return Err(FormatError::TooLarge);
    }
    let mut f = cbor::decode(file)?;
    let version: u16 = f.int()?;
    match version {
        0 => return Err(FormatError::Malformed),
        1 => {}
        _ => return Err(FormatError::UnknownVersion(version)),
    }
    let request = InvitationRequest {
        vault_id: f.array()?,
        keys: PublicKeys {
            signing: VerifyingKey::decode(&f.bytes()?)?,
            kem: KemPublicKey::decode(&f.bytes()?)?,
        },
        created_ms: f.int()?,
        name: f.optional_text()?,
        ways: f.optional_bytes()?,
        signature: f.array::<SIGNATURE_LEN>()?.to_vec(),
    };
    f.finish()?;
    if let Some(name) = &request.name
        && (name.is_empty() || name.len() > MAX_DISPLAY_NAME_LEN)
    {
        return Err(FormatError::Malformed);
    }
    if &request.vault_id != vault_id || request.stem() != stem {
        return Err(FormatError::AuthFailed);
    }
    if let Some(ways) = &request.ways
        && !is_valid_file_of(ways, &request.keys, vault_id)
    {
        return Err(FormatError::Malformed);
    }
    let message = cbor::encode(request.fields());
    (request.keys.signing).verify(LABEL_SIGN_REQUEST, &message, &request.signature)?;
    Ok(request)
}

/// Whether field 6 is a valid file of ways of this very person for this
/// storage. Whatever is wrong with it is one and the same reason to skip the
/// request. Above all, a newer version of that file does not make the request
/// one of a newer version. A way in it that is not tried is nothing wrong.
fn is_valid_file_of(file: &[u8], keys: &PublicKeys, vault_id: &[u8; 16]) -> bool {
    WaysFile::decode(file).is_ok_and(|ways| {
        &ways.vault_id == vault_id && ways.member == keys.id() && ways.verify(&keys.signing).is_ok()
    })
}
