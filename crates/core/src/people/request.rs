//! A request to be invited: a file `request/<name>.clq`.
//!
//! It also carries the ways in which the one who asks will sign in, so that
//! nothing is left to do after the approval.

use std::sync::Arc;

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use super::{Id, KeyRing, NewFile, PublicKeys, WaysFile, read_version, sign_array, verify_array};
use crate::{
    cbor::{Reader, Writer},
    fingerprint::FINGERPRINT_LEN,
    header::SIGNATURE_LEN,
    identity::Identity,
    labels::LABEL_SIGN_REQUEST,
    types::FormatError,
};

const VERSION: u16 = 1;

/// A request is read before anything in it is checked, and anybody can leave
/// one.
pub const MAX_REQUEST_LEN: usize = 32 << 10;
/// Bytes of UTF-8.
pub const MAX_REQUEST_NAME_LEN: usize = 64;

/// A request that is in order: whoever left it has the private keys and made it
/// for this storage. Who that is, only the fingerprint shows, compared over
/// another channel.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Request {
    pub storage_id: [u8; 16],
    pub keys: Arc<PublicKeys>,
    /// Milliseconds since 1970 by the clock of the one who asks. Not trusted.
    pub created_ms: u64,
    /// What the one who asks calls themselves. Nothing vouches for it: show
    /// it as unverified, with control characters escaped.
    pub name: Option<String>,
    /// Their file with ways to sign in, to be stored before the change that
    /// adds them. It is valid.
    pub ways: Option<NewFile>,
}

impl Request {
    /// Reads a request found under the name `<stem>.clq` in the folder of the
    /// storage. Any error means that the file is skipped.
    ///
    /// - `TooLarge`, `Malformed`: it is none, or a part of it is missing.
    /// - `UnknownVersion`: it says that it is of a newer program. Nothing else
    ///   of it was looked at, and anybody can have written that.
    /// - `AuthFailed`: it is for another storage, or not under its own name.
    /// - `BadSignature`: whoever left it does not have the private keys.
    pub fn read(bytes: &[u8], storage_id: &[u8; 16], stem: &str) -> Result<Request, FormatError> {
        Request::read_if(bytes, storage_id, |who| Request::stem_of(who) == stem)
    }

    /// The same for one that came another way than through the folder. There its
    /// file can have any name.
    pub fn read_unnamed(bytes: &[u8], storage_id: &[u8; 16]) -> Result<Request, FormatError> {
        Request::read_if(bytes, storage_id, |_| true)
    }

    fn read_if(
        bytes: &[u8],
        storage_id: &[u8; 16],
        is_in_place: impl Fn(&Id) -> bool,
    ) -> Result<Request, FormatError> {
        if bytes.len() > MAX_REQUEST_LEN {
            return Err(FormatError::TooLarge);
        }
        let mut r = Reader::new(bytes);
        read_version(&mut r, VERSION, 8)?;
        let for_storage = r.fixed()?;
        let keys = Arc::new(PublicKeys::decode(r.bytes()?, r.bytes()?)?);
        let created_ms = r.uint()?;
        let name = r.optional(Reader::text)?;
        let ways = r.optional(Reader::bytes)?;
        let signed = &bytes[..bytes.len() - r.left()];
        let signature = r.fixed::<SIGNATURE_LEN>()?;
        r.end()?;
        // No name is written as none, so that there is one encoding.
        if name.is_some_and(|name| name.is_empty() || name.len() > MAX_REQUEST_NAME_LEN) {
            return Err(FormatError::Malformed);
        }
        // Before the signatures, which cost much more than a stray file is
        // worth. Under another name it could hide a request, or stand in the
        // place of one.
        if for_storage != storage_id || !is_in_place(keys.id()) {
            return Err(FormatError::AuthFailed);
        }
        let ways = ways.map(|bytes| ways_of(&keys, storage_id, bytes));
        let ways = ways.transpose()?;
        verify_array(&keys, LABEL_SIGN_REQUEST, signed, signature)?;
        Ok(Request {
            storage_id: *storage_id,
            keys,
            created_ms,
            name: name.map(String::from),
            ways,
        })
    }

    /// The bytes of a new request, and what they say. `ways` is the file with
    /// the ways of `me`. `Malformed` if it is another one, or if the name is
    /// empty or too long; `TooLarge` if the ways do not fit.
    pub fn make(
        me: &Identity,
        storage_id: &[u8; 16],
        created_ms: u64,
        name: Option<&str>,
        ways: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Request), FormatError> {
        let keys = PublicKeys::of(me);
        let buffer = Writer::after(LABEL_SIGN_REQUEST)
            .array(7)
            .uint(VERSION)
            .bytes(storage_id)
            .bytes(&keys.signing)
            .bytes(&keys.kem)
            .uint(created_ms)
            .optional(name, Writer::text)
            .optional(ways, Writer::bytes)
            .finish();
        let mut bytes = sign_array(me, LABEL_SIGN_REQUEST, buffer);
        bytes.drain(..LABEL_SIGN_REQUEST.len());
        let request = Request::read_unnamed(&bytes, storage_id)?;
        Ok((bytes, request))
    }

    /// The name of the file without its extension.
    pub fn stem(&self) -> String {
        Request::stem_of(self.keys.id())
    }

    /// Of a request by the one who will have this id as a member: the first half of
    /// it.
    pub fn stem_of(who: &Id) -> String {
        HEXLOWER.encode(&who[..16])
    }

    /// What is compared before anybody approves.
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        self.keys.fingerprint()
    }
}

/// A file with ways of exactly this person for this storage.
fn ways_of(
    keys: &Arc<PublicKeys>,
    storage_id: &[u8; 16],
    bytes: &[u8],
) -> Result<NewFile, FormatError> {
    let mut ring = KeyRing::default();
    ring.insert(keys.clone());
    let hash = Sha256::digest(bytes).into();
    // Whatever is wrong with it, the request around it is none.
    WaysFile::read(bytes, &hash, storage_id, &ring).map_err(|_| FormatError::Malformed)?;
    Ok(NewFile {
        hash,
        bytes: bytes.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            NewRecoveryKey, NewWay, replace_ways,
            testing::{STORAGE, identity},
        },
        *,
    };

    fn ways(member: &Identity, storage_id: &[u8; 16]) -> NewFile {
        let key = NewRecoveryKey::random().given_out();
        replace_ways(
            member,
            storage_id,
            &[],
            |_| false,
            &[NewWay::Recovery(&key)],
        )
        .unwrap()
    }

    #[test]
    fn request_carries_the_ways_of_the_one_who_asks() {
        let (me, other) = (identity(1), identity(2));
        let own = ways(&me, &STORAGE);
        let make =
            |ways: &NewFile| Request::make(&me, &STORAGE, 5, Some("Anna"), Some(&ways.bytes));
        let (bytes, request) = make(&own).unwrap();
        assert_eq!(
            Request::read(&bytes, &STORAGE, &request.stem()),
            Ok(request.clone())
        );
        assert_eq!(request.ways, Some(own));
        assert_eq!(request.stem().len(), 32);

        for ways in [ways(&other, &STORAGE), ways(&me, &[8; 16])] {
            assert_eq!(make(&ways), Err(FormatError::Malformed));
        }
    }

    #[test]
    fn name_has_limits() {
        let make = |name: &str| Request::make(&identity(1), &STORAGE, 0, Some(name), None);
        assert!(make("a").is_ok());
        assert!(make(&"\u{44f}".repeat(32)).is_ok());
        for name in ["", &"a".repeat(65), &"\u{44f}".repeat(33)] {
            assert_eq!(make(name), Err(FormatError::Malformed));
        }
    }

    #[test]
    fn request_that_came_in_a_file_needs_no_name() {
        let me = identity(1);
        let own = ways(&me, &STORAGE);
        let (bytes, request) =
            Request::make(&me, &STORAGE, 5, Some("Anna"), Some(&own.bytes)).unwrap();
        assert_eq!(Request::read_unnamed(&bytes, &STORAGE), Ok(request));
        // Everything else is checked all the same.
        assert_eq!(
            Request::read_unnamed(&bytes, &[8; 16]),
            Err(FormatError::AuthFailed)
        );
        for at in (0..bytes.len()).step_by(97) {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert!(Request::read_unnamed(&changed, &STORAGE).is_err(), "{at}");
        }
        assert!(Request::read_unnamed(&[&bytes[..], &[0]].concat(), &STORAGE).is_err());
        let long = [&bytes[..], &[0; MAX_REQUEST_LEN]].concat();
        assert_eq!(
            Request::read_unnamed(&long, &STORAGE),
            Err(FormatError::TooLarge)
        );
    }

    /// Checking a signature costs much more than looking at the name.
    #[test]
    fn place_is_checked_before_the_signature() {
        let (mut bytes, request) = Request::make(&identity(1), &STORAGE, 5, None, None).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        let read = |storage_id, stem: &str| Request::read(&bytes, storage_id, stem);
        assert_eq!(
            read(&STORAGE, &request.stem()),
            Err(FormatError::BadSignature)
        );
        assert_eq!(
            read(&[8; 16], &request.stem()),
            Err(FormatError::AuthFailed)
        );
        assert_eq!(read(&STORAGE, "other"), Err(FormatError::AuthFailed));
    }
}
