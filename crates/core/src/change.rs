//! New directories and links, and entries at a new place. For the content of
//! files see [`crate::file`].

use sha2::{Digest, Sha256};

use crate::{
    access::{check_root, root_of, verify_file},
    entry::{EntryFile, EntryKind, EntryMeta, open_meta, seal_meta},
    file::Target,
    header::{
        FileHeader, VerifyingKey, merkle_root, sign_header, unwrap_file_key, verify_header,
        wrap_file_key,
    },
    names::shorten,
    types::{FormatError, Secret, fill_random},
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
/// The header of a file keeps its root and its key. A former member can know
/// the key under an older root; wrapped under the current one it would be used
/// for new content. This way the next change of the content replaces it.
/// Directories and links have no content and get a new key at once. The time
/// of `target` is used only for directories.
pub fn relocate(
    target: &Target<'_>,
    entry: &EntryFile,
) -> Result<(EntryFile, EntryMeta), FormatError> {
    let h = &entry.header;
    verify_file(target.access, h, &entry.signature)?;
    let root = root_of(target.access, h)?;
    let key = unwrap_file_key(root, &h.file_id, &h.wrapped_file_key)?;
    let mut meta = open_meta(&key, &h.file_id, h.kind, &h.meta_enc)?;
    let version = next_version(h.version.max(target.version_at_place))?;
    if let EntryMeta::Directory { mtime_ms, .. } = &mut meta {
        *mtime_ms = target.mtime_ms;
    }
    if h.kind != EntryKind::File {
        return Ok((seal(target, h.file_id, &meta, version)?, meta));
    }
    check_root(target.access, &target.writer)?;
    let header = FileHeader {
        parent_dir_id: target.dir_id,
        enc_name_hash: Sha256::digest(target.enc_name).into(),
        version,
        signer: target.writer.signer().id(),
        ..h.clone()
    };
    Ok((sign(target, header, entry.leaves.clone()), meta))
}

/// The same entry at the same place, with the signer of `target` instead of a
/// former member whose key is `signer`. Everything else stays, so two devices of one person
/// make the same file.
///
/// Only for an entry that this device knew before the revocation, or that a
/// human has checked: a forgery would become authentic.
pub fn sign_again(
    target: &Target<'_>,
    entry: &EntryFile,
    signer: &VerifyingKey,
) -> Result<EntryFile, FormatError> {
    let h = &entry.header;
    verify_header(h, target.access.storage_id(), &entry.signature, signer)?;
    check_root(target.access, &target.writer)?;
    if place_of(h) != target.place() || root_of(target.access, h).is_err() {
        return Err(FormatError::Malformed);
    }
    let header = FileHeader {
        version: next_version(h.version.max(target.version_at_place))?,
        signer: target.writer.signer().id(),
        ..h.clone()
    };
    Ok(sign(target, header, entry.leaves.clone()))
}

/// The same directory or link at the same place, with a new key under the root
/// of `target`. For an entry under an older one, whose key a former member can
/// know: open it and pass what it gave. Files need
/// new blocks: see [`crate::file::File::commit`].
pub fn reseal(
    target: &Target<'_>,
    entry: &EntryFile,
    meta: &EntryMeta,
) -> Result<EntryFile, FormatError> {
    let h = &entry.header;
    if h.kind == EntryKind::File || meta.kind() != h.kind || place_of(h) != target.place() {
        return Err(FormatError::Malformed);
    }
    let version = next_version(h.version.max(target.version_at_place))?;
    seal(target, h.file_id, meta, version)
}

/// The directory of an entry and the hash of its full encrypted name.
pub(crate) fn place_of(h: &FileHeader) -> ([u8; 16], [u8; 32]) {
    (h.parent_dir_id, h.enc_name_hash)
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
    check_root(target.access, &target.writer)?;
    let key = Secret::random();
    let header = FileHeader {
        kind: meta.kind(),
        root: target.writer.root().change,
        file_id,
        parent_dir_id: target.dir_id,
        enc_name_hash: Sha256::digest(target.enc_name).into(),
        version,
        plain_len: 0,
        meta_enc: seal_meta(&key, &file_id, meta)?,
        wrapped_file_key: wrap_file_key(&target.writer, &file_id, &key),
        merkle_root: merkle_root(&[]),
        signer: target.writer.signer().id(),
    };
    Ok(sign(target, header, Vec::new()))
}

pub(crate) fn sign(target: &Target<'_>, header: FileHeader, leaves: Vec<[u8; 32]>) -> EntryFile {
    let is_long = shorten(target.enc_name).is_some();
    EntryFile {
        signature: sign_header(&header, target.access.storage_id(), &target.writer),
        header,
        long_name: is_long.then(|| target.enc_name.into()),
        leaves,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        access::{Access, RootKeys, Writer, change_of_epoch},
        config::{Config, EpochAccess, Member, create_vault, rotate},
        entry::open_entry,
        file::File,
        names::encrypt_name,
        slots::{Identity, SlotPayload, seal_recipient_slot},
    };

    fn vault() -> (Config, EpochAccess, SlotPayload) {
        let me = SlotPayload {
            root: Secret::random(),
            identity: Identity::generate(),
        };
        let first = Member {
            verifying_key: me.identity.signing.verifying_key(),
            kem_public: me.identity.kem.public_key(),
            slots: vec![seal_recipient_slot(&me.identity.kem.public_key(), &me.root)],
        };
        let cfg = create_vault(false, first, &me);
        let access = EpochAccess::new(&cfg, &me.root).unwrap();
        (cfg, access, me)
    }

    fn enc_name(access: &EpochAccess, dir_id: &[u8; 16], name: &str) -> String {
        encrypt_name(access.name_key(), dir_id, name).unwrap()
    }

    fn target<'a>(
        access: &'a EpochAccess,
        me: &'a SlotPayload,
        dir_id: [u8; 16],
        enc_name: &'a str,
        version_at_place: u64,
    ) -> Target<'a> {
        Target {
            access,
            writer: Writer::new(&me.identity, access.current_root()),
            dir_id,
            enc_name,
            mtime_ms: 7,
            version_at_place,
        }
    }

    #[test]
    fn links_and_directories_open_where_they_were_put() {
        let (cfg, access, me) = vault();
        let from = enc_name(&access, &[1; 16], "from");
        let (dir, dir_meta) = create_directory(&target(&access, &me, [1; 16], &from, 4)).unwrap();
        let (link, link_meta) =
            create_symlink(&target(&access, &me, [1; 16], &from, 0), "../x").unwrap();
        assert_eq!((dir.header.version, link.header.version), (5, 1));
        for (entry, meta) in [(&dir, &dir_meta), (&link, &link_meta)] {
            let read = open_entry(&access, &[1; 16], &from, &entry.encode());
            assert_eq!(read.unwrap(), (entry.clone(), "from".into(), meta.clone()));
        }
        let empty = create_symlink(&target(&access, &me, [1; 16], &from, 0), "");
        assert_eq!(empty.unwrap_err(), FormatError::InvalidName);
        let last = create_directory(&target(&access, &me, [1; 16], &from, u64::MAX));
        assert_eq!(last.unwrap_err(), FormatError::Malformed);

        let (cfg, root) = rotate(&cfg, &me, &[]).unwrap();
        let access = EpochAccess::new(&cfg, &root).unwrap();
        let to = enc_name(&access, &[2; 16], "to");
        for (version_at_place, version) in [(0, 6), (9, 10)] {
            let place = target(&access, &me, [2; 16], &to, version_at_place);
            let (moved, meta) = relocate(&place, &dir).unwrap();
            assert_eq!(moved.header.version, version);
            assert_eq!(moved.header.root, change_of_epoch(1));
            assert_eq!(
                (moved.header.file_id, &meta),
                (dir.header.file_id, &dir_meta)
            );
            let read = open_entry(&access, &[2; 16], &to, &moved.encode());
            assert_eq!(read.unwrap(), (moved, "to".into(), meta));
        }
        // What nobody has signed does not get a signature.
        let mut forged = dir.clone();
        forged.header.version = 3;
        let result = relocate(&target(&access, &me, [2; 16], &to, 0), &forged);
        assert_eq!(result.unwrap_err(), FormatError::BadSignature);
        let old_root = RootKeys::of(&me.root, &cfg.vault_id, change_of_epoch(1));
        let result = create_directory(&Target {
            writer: Writer::new(&me.identity, &old_root),
            ..target(&access, &me, [2; 16], &to, 0)
        });
        assert_eq!(result.unwrap_err(), FormatError::AuthFailed);
    }

    #[test]
    fn only_the_signature_and_the_version_change() {
        let (_, access, me) = vault();
        let bob = SlotPayload {
            root: Secret::from_bytes(*me.root.expose()),
            identity: Identity::generate(),
        };
        let name = enc_name(&access, &[1; 16], "name");
        let here = target(&access, &me, [1; 16], &name, 0);
        let by_bob = target(&access, &bob, [1; 16], &name, 2);
        let (old, _) = create_directory(&by_bob).unwrap();
        let key = bob.identity.signing.verifying_key();
        let new = sign_again(&here, &old, &key).unwrap();
        assert_eq!(new, sign_again(&here, &old, &key).unwrap());
        assert!(verify_file(&access, &new.header, &new.signature).is_ok());
        let expected = FileHeader {
            version: 4,
            signer: me.identity.id(),
            ..old.header.clone()
        };
        assert_eq!(new.header, expected);

        let wrong_key = me.identity.signing.verifying_key();
        let result = sign_again(&here, &old, &wrong_key);
        assert_eq!(result.unwrap_err(), FormatError::BadSignature);
        let elsewhere = target(&access, &me, [2; 16], &name, 0);
        let result = sign_again(&elsewhere, &old, &key);
        assert_eq!(result.unwrap_err(), FormatError::Malformed);
        let other_name = target(&access, &me, [1; 16], "other", 0);
        let result = sign_again(&other_name, &old, &key);
        assert_eq!(result.unwrap_err(), FormatError::Malformed);
    }

    /// A key that a former member may know must not get under a newer root, and
    /// two devices must make the same header.
    #[test]
    fn renaming_and_signing_again_keep_what_is_sealed() {
        let (cfg, access, me) = vault();
        let name = enc_name(&access, &[1; 16], "name");
        let here = target(&access, &me, [1; 16], &name, 0);
        let mut file = File::create(&access, &here.writer).unwrap();
        let none = |_| -> Result<Vec<u8>, FormatError> { panic!("nothing is stored") };
        file.write(0, b"content", none).unwrap();
        let mode = file.write_mode(&here);
        let prepared = file.commit(&here, mode, none, |_, _| Ok(()));
        let old = prepared.unwrap().confirm();

        let (cfg, root) = rotate(&cfg, &me, &[]).unwrap();
        let access = EpochAccess::new(&cfg, &root).unwrap();
        let other = enc_name(&access, &[2; 16], "other");
        let there = target(&access, &me, [2; 16], &other, 0);
        let (moved, _) = relocate(&there, &old).unwrap();
        let here = target(&access, &me, [1; 16], &name, 0);
        let key = me.identity.signing.verifying_key();
        let signed = sign_again(&here, &old, &key).unwrap();
        assert_ne!(here.writer.root().change, old.header.root);
        for new in [&moved, &signed] {
            let (new_h, old_h) = (&new.header, &old.header);
            assert_eq!(new_h.root, change_of_epoch(0));
            assert_eq!(new_h.root, old_h.root);
            assert_eq!(new_h.wrapped_file_key, old_h.wrapped_file_key);
            assert_eq!(new_h.meta_enc, old_h.meta_enc);
            assert_eq!(new_h.plain_len, old_h.plain_len);
            assert_eq!(new_h.merkle_root, old_h.merkle_root);
            assert_eq!(new_h.file_id, old_h.file_id);
            assert_eq!(new.leaves, old.leaves);
            assert_eq!(new_h.version, 2);
        }
        let read = open_entry(&access, &[2; 16], &other, &moved.encode());
        assert_eq!(read.unwrap().1, "other");
    }

    /// Also where nothing is wrapped under the root, so that no other step
    /// would notice.
    #[test]
    fn nothing_is_signed_for_a_root_that_is_not_known() {
        let (cfg, access, me) = vault();
        let name = enc_name(&access, &[1; 16], "name");
        let here = target(&access, &me, [1; 16], &name, 0);
        let (dir, _) = create_directory(&here).unwrap();
        let h = &dir.header;
        let key = unwrap_file_key(here.writer.root(), &h.file_id, &h.wrapped_file_key).unwrap();
        let meta = EntryMeta::File {
            size: 0,
            mtime_ms: 7,
        };
        let header = FileHeader {
            kind: meta.kind(),
            meta_enc: seal_meta(&key, &h.file_id, &meta).unwrap(),
            ..h.clone()
        };
        let file = sign(&here, header, Vec::new());
        let signer = me.identity.signing.verifying_key();
        assert!(relocate(&here, &file).is_ok());
        assert!(sign_again(&here, &file, &signer).is_ok());

        let unknown = RootKeys::of(&Secret::random(), &cfg.vault_id, change_of_epoch(0));
        let here = Target {
            writer: Writer::new(&me.identity, &unknown),
            ..here
        };
        let result = relocate(&here, &file);
        assert_eq!(result.unwrap_err(), FormatError::AuthFailed);
        let result = sign_again(&here, &file, &signer);
        assert_eq!(result.unwrap_err(), FormatError::AuthFailed);
    }

    #[test]
    fn resealed_entry_keeps_its_id_and_meta_under_a_new_key() {
        let (cfg, access, me) = vault();
        let name = enc_name(&access, &[1; 16], "name");
        let here = target(&access, &me, [1; 16], &name, 3);
        let (old, meta) = create_directory(&here).unwrap();
        let new = reseal(&here, &old, &meta).unwrap();
        let h = &new.header;
        assert_eq!(
            (h.file_id, h.version, h.root),
            (old.header.file_id, 5, change_of_epoch(cfg.epoch))
        );
        assert_ne!(h.wrapped_file_key, old.header.wrapped_file_key);
        let key = unwrap_file_key(
            &RootKeys::of(&me.root, &cfg.vault_id, change_of_epoch(cfg.epoch)),
            &h.file_id,
            &h.wrapped_file_key,
        )
        .unwrap();
        assert_eq!(
            open_meta(&key, &h.file_id, h.kind, &h.meta_enc).unwrap(),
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
        for (dir_id, name) in [([2; 16], &name[..]), ([1; 16], "other")] {
            let elsewhere = target(&access, &me, dir_id, name, 0);
            let result = reseal(&elsewhere, &old, &meta);
            assert_eq!(result.unwrap_err(), FormatError::Malformed);
        }
        let mut file = old.clone();
        file.header.kind = EntryKind::File;
        assert_eq!(
            reseal(&here, &file, &meta).unwrap_err(),
            FormatError::Malformed
        );
    }
}
