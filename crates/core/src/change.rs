//! New directories and links, and entries at a new place. For the content of
//! files see [`crate::file`].

use sha2::{Digest, Sha256};

use crate::{
    config::verify_file,
    entry::{EntryFile, EntryKind, EntryMeta, open_meta, seal_meta},
    file::Target,
    header::{
        FileHeader, VerifyingKey, merkle_root, sign_header, unwrap_file_key, verify_header,
        wrap_file_key,
    },
    keys::derive_epoch_keys,
    names::shorten,
    types::{FormatError, Secret, Suite, fill_random},
};

/// A new empty directory. Returns also its id: make its folder before the
/// header is stored.
pub fn create_directory(target: &Target<'_>) -> Result<(EntryFile, EntryMeta), FormatError> {
    let mut dir_id = [0; 16];
    fill_random(&mut dir_id);
    let mtime_ms = target.mtime_ms;
    create(target, EntryMeta::Directory { dir_id, mtime_ms })
}

/// A new symbolic link. The link is stored as is.
pub fn create_symlink(
    target: &Target<'_>,
    link: &str,
) -> Result<(EntryFile, EntryMeta), FormatError> {
    let mtime_ms = target.mtime_ms;
    let link = link.into();
    create(
        target,
        EntryMeta::Symlink {
            target: link,
            mtime_ms,
        },
    )
}

fn create(target: &Target<'_>, meta: EntryMeta) -> Result<(EntryFile, EntryMeta), FormatError> {
    let mut file_id = [0; 16];
    fill_random(&mut file_id);
    let version = next_version(target.version_at_place)?;
    Ok((seal(target, file_id, &meta, version)?, meta))
}

/// The same entry for another place.
///
/// The header of a file keeps its epoch and its key. A revoked member can know
/// the key of a past epoch; wrapped for the current one it would be used for
/// new content. This way the next change of the content replaces it.
/// Directories and links have no content and get a new key at once. The time
/// of `target` is used only for directories.
pub fn relocate(
    target: &Target<'_>,
    entry: &EntryFile,
) -> Result<(EntryFile, EntryMeta), FormatError> {
    let Target { cfg, me, .. } = target;
    let h = &entry.header;
    verify_file(cfg, h, &entry.signature)?;
    let keys = derive_epoch_keys(&cfg.epoch_root(&me.root, h.epoch)?, &cfg.vault_id, h.epoch);
    let key = unwrap_file_key(&keys, h.suite, &h.file_id, &h.wrapped_file_key)?;
    let mut meta = open_meta(h.suite, &key, &h.file_id, h.kind, &h.meta_enc)?;
    let version = next_version(h.version.max(target.version_at_place))?;
    if let EntryMeta::Directory { mtime_ms, .. } = &mut meta {
        *mtime_ms = target.mtime_ms;
    }
    if h.kind != EntryKind::File {
        return Ok((seal(target, h.file_id, &meta, version)?, meta));
    }
    cfg.check_root(&me.root)?;
    let header = FileHeader {
        parent_dir_id: target.dir_id,
        enc_name_hash: Sha256::digest(target.enc_name).into(),
        version,
        signer: me.identity.id(),
        ..h.clone()
    };
    Ok((sign(target, header, entry.leaves.clone()), meta))
}

/// The same entry at the same place, signed by `me` instead of a former member
/// whose key is `signer`. Everything else stays, so two devices of one person
/// make the same file.
///
/// Only for an entry that this device knew before the revocation, or that a
/// human has checked: a forgery would become authentic.
pub fn sign_again(
    target: &Target<'_>,
    entry: &EntryFile,
    signer: &VerifyingKey,
) -> Result<EntryFile, FormatError> {
    let Target { cfg, me, .. } = target;
    let h = &entry.header;
    verify_header(h, &cfg.vault_id, &entry.signature, signer)?;
    cfg.check_root(&me.root)?;
    let is_same_place = h.parent_dir_id == target.dir_id
        && h.enc_name_hash == <[u8; 32]>::from(Sha256::digest(target.enc_name));
    if !is_same_place || h.epoch > cfg.epoch {
        return Err(FormatError::Malformed);
    }
    let header = FileHeader {
        version: next_version(h.version.max(target.version_at_place))?,
        signer: me.identity.id(),
        ..h.clone()
    };
    Ok(sign(target, header, entry.leaves.clone()))
}

/// The same directory or link at the same place, under a new key of the
/// current epoch. For an entry of a past epoch, whose key a former member can
/// know, or of a branch of the configuration that was left: open it with that
/// configuration and pass what it gave. Files need new blocks: see
/// [`crate::file::File::commit`].
pub fn reseal(
    target: &Target<'_>,
    entry: &EntryFile,
    meta: &EntryMeta,
) -> Result<EntryFile, FormatError> {
    let h = &entry.header;
    if h.kind == EntryKind::File || meta.kind() != h.kind {
        return Err(FormatError::Malformed);
    }
    let version = next_version(h.version.max(target.version_at_place))?;
    seal(target, h.file_id, meta, version)
}

fn next_version(used: u64) -> Result<u64, FormatError> {
    used.checked_add(1).ok_or(FormatError::Malformed)
}

/// An entry without blocks, with a new key.
fn seal(
    target: &Target<'_>,
    file_id: [u8; 16],
    meta: &EntryMeta,
    version: u64,
) -> Result<EntryFile, FormatError> {
    let Target { cfg, me, .. } = target;
    cfg.check_root(&me.root)?;
    let suite = Suite::from_id(cfg.suite_id)?;
    let keys = derive_epoch_keys(&me.root, &cfg.vault_id, cfg.epoch);
    let key = Secret::random();
    let header = FileHeader {
        suite,
        kind: meta.kind(),
        epoch: cfg.epoch,
        file_id,
        parent_dir_id: target.dir_id,
        enc_name_hash: Sha256::digest(target.enc_name).into(),
        version,
        plain_len: 0,
        key_writes: 1,
        meta_enc: seal_meta(suite, &key, &file_id, meta)?,
        wrapped_file_key: wrap_file_key(&keys, suite, &file_id, &key),
        merkle_root: merkle_root(&[]),
        signer: me.identity.id(),
    };
    Ok(sign(target, header, Vec::new()))
}

pub(crate) fn sign(target: &Target<'_>, header: FileHeader, leaves: Vec<[u8; 32]>) -> EntryFile {
    let Target { cfg, me, .. } = target;
    let is_long = shorten(target.enc_name, cfg.shorten_threshold).is_some();
    EntryFile {
        signature: sign_header(&header, &cfg.vault_id, &me.identity.signing),
        header,
        long_name: is_long.then(|| target.enc_name.into()),
        leaves,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{Config, Member, create_vault, rotate},
        entry::open_entry,
        names::encrypt_name,
        slots::{Identity, SlotPayload, seal_recipient_slot},
    };

    const SUITE: Suite = Suite::Aes256Gcm;

    fn vault() -> (Config, SlotPayload) {
        let me = SlotPayload {
            root: Secret::random(),
            identity: Identity::generate(),
        };
        let first = Member {
            verifying_key: me.identity.signing.verifying_key(),
            kem_public: me.identity.kem.public_key(),
            slots: vec![seal_recipient_slot(
                SUITE,
                &me.identity.kem.public_key(),
                &me.root,
            )],
        };
        (create_vault(SUITE, false, first, &me), me)
    }

    fn enc_name(cfg: &Config, me: &SlotPayload, dir_id: &[u8; 16], name: &str) -> String {
        encrypt_name(&cfg.name_key(&me.root).unwrap(), dir_id, name).unwrap()
    }

    fn target<'a>(
        cfg: &'a Config,
        me: &'a SlotPayload,
        dir_id: [u8; 16],
        enc_name: &'a str,
        version_at_place: u64,
    ) -> Target<'a> {
        Target {
            cfg,
            me,
            dir_id,
            enc_name,
            mtime_ms: 7,
            version_at_place,
        }
    }

    #[test]
    fn links_and_directories_open_where_they_were_put() {
        let (cfg, mut me) = vault();
        let from = enc_name(&cfg, &me, &[1; 16], "from");
        let (dir, dir_meta) = create_directory(&target(&cfg, &me, [1; 16], &from, 4)).unwrap();
        let (link, link_meta) =
            create_symlink(&target(&cfg, &me, [1; 16], &from, 0), "../x").unwrap();
        assert_eq!((dir.header.version, link.header.version), (5, 1));
        for (entry, meta) in [(&dir, &dir_meta), (&link, &link_meta)] {
            let read = open_entry(&cfg, &me.root, &[1; 16], &from, &entry.encode());
            assert_eq!(read.unwrap(), (entry.clone(), "from".into(), meta.clone()));
        }
        let empty = create_symlink(&target(&cfg, &me, [1; 16], &from, 0), "");
        assert_eq!(empty.unwrap_err(), FormatError::InvalidName);
        let last = create_directory(&target(&cfg, &me, [1; 16], &from, u64::MAX));
        assert_eq!(last.unwrap_err(), FormatError::Malformed);

        let (cfg, root) = rotate(&cfg, &me, &[]).unwrap();
        let old_root = std::mem::replace(&mut me.root, root);
        let to = enc_name(&cfg, &me, &[2; 16], "to");
        for (version_at_place, version) in [(0, 6), (9, 10)] {
            let place = target(&cfg, &me, [2; 16], &to, version_at_place);
            let (moved, meta) = relocate(&place, &dir).unwrap();
            assert_eq!((moved.header.version, moved.header.epoch), (version, 1));
            assert_eq!(
                (moved.header.file_id, &meta),
                (dir.header.file_id, &dir_meta)
            );
            let read = open_entry(&cfg, &me.root, &[2; 16], &to, &moved.encode());
            assert_eq!(read.unwrap(), (moved, "to".into(), meta));
        }
        // What nobody has signed does not get a signature.
        let mut forged = dir.clone();
        forged.header.version = 3;
        let result = relocate(&target(&cfg, &me, [2; 16], &to, 0), &forged);
        assert_eq!(result.unwrap_err(), FormatError::BadSignature);
        me.root = old_root;
        let result = create_directory(&target(&cfg, &me, [2; 16], &to, 0));
        assert_eq!(result.unwrap_err(), FormatError::AuthFailed);
    }

    #[test]
    fn only_the_signature_and_the_version_change() {
        let (cfg, me) = vault();
        let bob = SlotPayload {
            root: Secret::from_bytes(*me.root.expose()),
            identity: Identity::generate(),
        };
        let name = enc_name(&cfg, &me, &[1; 16], "name");
        let here = target(&cfg, &me, [1; 16], &name, 0);
        let by_bob = target(&cfg, &bob, [1; 16], &name, 2);
        let (old, _) = create_directory(&by_bob).unwrap();
        let key = bob.identity.signing.verifying_key();
        let new = sign_again(&here, &old, &key).unwrap();
        assert_eq!(new, sign_again(&here, &old, &key).unwrap());
        assert!(verify_file(&cfg, &new.header, &new.signature).is_ok());
        let expected = FileHeader {
            version: 4,
            signer: me.identity.id(),
            ..old.header.clone()
        };
        assert_eq!(new.header, expected);

        let wrong_key = me.identity.signing.verifying_key();
        let result = sign_again(&here, &old, &wrong_key);
        assert_eq!(result.unwrap_err(), FormatError::BadSignature);
        let elsewhere = target(&cfg, &me, [2; 16], &name, 0);
        let result = sign_again(&elsewhere, &old, &key);
        assert_eq!(result.unwrap_err(), FormatError::Malformed);
        let other_name = target(&cfg, &me, [1; 16], "other", 0);
        let result = sign_again(&other_name, &old, &key);
        assert_eq!(result.unwrap_err(), FormatError::Malformed);
    }

    #[test]
    fn resealed_entry_keeps_its_id_and_meta_under_a_new_key() {
        let (cfg, me) = vault();
        let name = enc_name(&cfg, &me, &[1; 16], "name");
        let here = target(&cfg, &me, [1; 16], &name, 3);
        let (old, meta) = create_directory(&here).unwrap();
        let new = reseal(&here, &old, &meta).unwrap();
        let h = &new.header;
        assert_eq!(
            (h.file_id, h.version, h.epoch),
            (old.header.file_id, 5, cfg.epoch)
        );
        assert_ne!(h.wrapped_file_key, old.header.wrapped_file_key);
        let key = unwrap_file_key(
            &derive_epoch_keys(&me.root, &cfg.vault_id, cfg.epoch),
            h.suite,
            &h.file_id,
            &h.wrapped_file_key,
        )
        .unwrap();
        assert_eq!(
            open_meta(h.suite, &key, &h.file_id, h.kind, &h.meta_enc).unwrap(),
            meta
        );

        let link = EntryMeta::Symlink {
            target: "x".into(),
            mtime_ms: 0,
        };
        assert_eq!(
            reseal(&here, &old, &link).unwrap_err(),
            FormatError::Malformed
        );
        let mut file = old.clone();
        file.header.kind = EntryKind::File;
        assert_eq!(
            reseal(&here, &file, &meta).unwrap_err(),
            FormatError::Malformed
        );
    }
}
