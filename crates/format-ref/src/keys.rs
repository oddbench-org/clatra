//! Key hierarchy: root key → purpose keys → wrapped keys.

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{
    aead,
    types::{FormatError, Secret},
};

pub(crate) const LABEL_FILE_WRAP: &str = "clatra/v1/file-wrap";
pub(crate) const LABEL_OLDER_ROOTS: &str = "clatra/v1/older-roots";
pub(crate) const LABEL_ENTRY_NAME: &str = "clatra/v1/entry-name";
pub(crate) const LABEL_ROOT_CHECK: &str = "clatra/v1/root-check";

/// Everything that is derived from one root. The context is empty: the change
/// that brought the root does not go into it.
pub struct RootKeys {
    /// Wraps the keys of files.
    pub file_wrap: Secret<32>,
    /// Wraps the older roots that a change passes on.
    pub older_roots: Secret<32>,
    /// Encrypts names. For now only that of the root of the first change does.
    pub name_key: Secret<64>,
    /// Public. Shows that a root is the right one.
    pub check: [u8; 32],
}

impl RootKeys {
    pub fn of(root: &Secret<32>, vault_id: &[u8; 16]) -> RootKeys {
        let root = root.expose();
        RootKeys {
            file_wrap: hkdf_sha512(vault_id, root, LABEL_FILE_WRAP, &[]),
            older_roots: hkdf_sha512(vault_id, root, LABEL_OLDER_ROOTS, &[]),
            name_key: hkdf_sha512(vault_id, root, LABEL_ENTRY_NAME, &[]),
            check: *hkdf_sha512(vault_id, root, LABEL_ROOT_CHECK, &[]).expose(),
        }
    }
}

/// HKDF-SHA-512 with `info = label || context`: `KDF` with a result of 32
/// bytes, `KDF64` with one of 64.
pub(crate) fn hkdf_sha512<const N: usize>(
    salt: &[u8],
    ikm: &[u8],
    label: &str,
    context: &[u8],
) -> Secret<N> {
    const { assert!(N == 32 || N == 64) };
    let mut okm = Zeroizing::new([0; N]);
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand_multi_info(&[label.as_bytes(), context], &mut *okm)
        .expect("a valid HKDF-SHA-512 output length");
    Secret::from_bytes(*okm)
}

/// Unwraps a key of known length into a container that wipes itself.
pub(crate) fn unwrap_secret<const N: usize>(
    kek: &Secret<32>,
    aad: &[u8],
    wrapped: &[u8],
) -> Result<Secret<N>, FormatError> {
    let plain = Zeroizing::new(aead::open(kek, aad, wrapped)?);
    let bytes =
        Zeroizing::new(<[u8; N]>::try_from(&plain[..]).map_err(|_| FormatError::Malformed)?);
    Ok(Secret::from_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        change_set::LABEL_SIGN_CONFIG,
        entry::LABEL_FILE_META,
        fingerprint::{LABEL_FINGERPRINT, LABEL_WORDS},
        header::{LABEL_FILE_KEY, LABEL_SIGN_FILE},
        identity::{LABEL_MEMBER, LABEL_ROOT},
        invitation_request::LABEL_SIGN_REQUEST,
        ways::{
            LABEL_KEYFILE, LABEL_PASSWORD, LABEL_RECOVERY, LABEL_RECOVERY_CHECK, LABEL_SIGN_WAYS,
        },
    };
    use std::{collections::BTreeSet, fs, path::Path};

    const VAULT: [u8; 16] = [7; 16];

    fn root() -> Secret<32> {
        Secret::from_bytes([1; 32])
    }

    #[test]
    fn keys_of_a_root_are_distinct() {
        let k = RootKeys::of(&root(), &VAULT);
        let short = [k.file_wrap.expose(), k.older_roots.expose(), &k.check];
        for (i, a) in short.iter().enumerate() {
            assert!(short[..i].iter().all(|b| a != b));
            assert_ne!(a[..], k.name_key.expose()[..32]);
        }
    }

    #[test]
    fn root_and_storage_change_every_key() {
        let all = |root: [u8; 32], vault_id| {
            let k = RootKeys::of(&Secret::from_bytes(root), vault_id);
            [
                k.file_wrap.expose().to_vec(),
                k.older_roots.expose().to_vec(),
                k.name_key.expose().to_vec(),
                k.check.to_vec(),
            ]
        };
        let keys = all([1; 32], &VAULT);
        for other in [all([2; 32], &VAULT), all([1; 32], &[8; 16])] {
            assert!(keys.iter().zip(&other).all(|(a, b)| a != b));
        }
    }

    /// Every label, also those of signatures and hashes.
    const LABELS: [&str; 18] = [
        LABEL_FILE_WRAP,
        LABEL_OLDER_ROOTS,
        LABEL_ENTRY_NAME,
        LABEL_ROOT_CHECK,
        LABEL_FILE_KEY,
        LABEL_FILE_META,
        LABEL_ROOT,
        LABEL_PASSWORD,
        LABEL_RECOVERY,
        LABEL_KEYFILE,
        LABEL_RECOVERY_CHECK,
        LABEL_FINGERPRINT,
        LABEL_WORDS,
        LABEL_MEMBER,
        LABEL_SIGN_FILE,
        LABEL_SIGN_CONFIG,
        LABEL_SIGN_WAYS,
        LABEL_SIGN_REQUEST,
    ];

    /// Otherwise two labels with what follows them could give the same bytes.
    #[test]
    fn no_label_begins_another() {
        for (i, a) in LABELS.iter().enumerate() {
            for (j, b) in LABELS.iter().enumerate() {
                assert!(i == j || !a.starts_with(b), "{a} {b}");
            }
        }
    }

    /// The labels that stand anywhere in the files of this directory.
    fn labels_in(dir: &Path, found: &mut BTreeSet<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                labels_in(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = fs::read_to_string(&path).unwrap();
                // In two parts, so that this line is not found.
                let begin = concat!("\"clatra", "/v1/");
                found.extend(text.split(begin).skip(1).map(|rest| {
                    let end = rest.find('"').unwrap();
                    [&begin[1..], &rest[..end]].concat()
                }));
            }
        }
    }

    #[test]
    fn no_label_is_left_out() {
        let mut found = BTreeSet::new();
        labels_in(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        assert_eq!(found, LABELS.map(String::from).into());
    }
}
