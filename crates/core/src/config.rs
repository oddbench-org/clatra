//! Storage configuration: members, epochs and the signed version chain.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeInclusive,
};

use ciborium::Value;
use hkdf::hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};

use crate::{
    aead::sealed_len,
    cbor::{self, Fields},
    header::{FileHeader, SIGNATURE_LEN, VerifyingKey, verify_header},
    keys::{derive_epoch_keys, unwrap_secret, wrap_key},
    names::SHORTEN_THRESHOLD,
    slots::{
        Argon2Params, Identity, KemPublicKey, SealedRoot, Slot, SlotPayload, fingerprint,
        member_id, seal_recipient_slot, seal_root,
    },
    types::{FormatError, Secret, Suite, fill_random},
};

pub const FORMAT_VERSION: u16 = 1;

const STATE_VERSION: u8 = 1;

/// Between the length of a shortened name and what common file systems allow
/// for a name with an extension.
pub const THRESHOLD_RANGE: RangeInclusive<u16> = 43..=250;

const LABEL_SIGN_CONFIG: &str = "clatra/v1/sign-config";
const LABEL_NAME_KEY: &str = "clatra/v1/name-key";
const LABEL_PREV_ROOT: &str = "clatra/v1/prev-root";

#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub verifying_key: VerifyingKey,
    pub kem_public: KemPublicKey,
    /// Every way this person opens the storage, at least one. Keeping them in
    /// one member means that revocation closes all of them at once.
    pub slots: Vec<Slot>,
}

impl Member {
    /// A member known only by their public keys. Compare the fingerprint over
    /// an independent channel first.
    pub fn recipient(
        suite: Suite,
        verifying_key: VerifyingKey,
        kem_public: KemPublicKey,
        root: &Secret<32>,
    ) -> Member {
        Member {
            slots: vec![seal_recipient_slot(suite, &kem_public, root)],
            verifying_key,
            kem_public,
        }
    }

    pub fn id(&self) -> [u8; 32] {
        member_id(&self.verifying_key, &self.kem_public)
    }

    fn matches(&self, identity: &Identity) -> bool {
        self.verifying_key == identity.signing.verifying_key()
            && self.kem_public == identity.kem.public_key()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub format_version: u16,
    pub vault_id: [u8; 16],
    pub suite_id: u16,
    pub epoch: u32,
    /// Grows by one with every configuration version.
    pub seq: u64,
    /// `None` only in the first version.
    pub prev_hash: Option<[u8; 32]>,
    pub shorten_threshold: u16,
    pub padding: bool,
    pub members: Vec<Member>,
    /// Item `e` is the root of epoch `e` wrapped under epoch `e + 1`.
    pub wrapped_prev_roots: Vec<Vec<u8>>,
    pub wrapped_name_key: Vec<u8>,
    pub signer: [u8; 32],
    pub signature: Vec<u8>,
    pub mac: [u8; 64],
}

/// Whether a first-seen configuration can be trusted without a person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Signed by the key that opened it.
    SignedBySelf,
    /// Signed by someone else: anyone can encapsulate a root to a public key,
    /// so this fingerprint must be compared over an independent channel.
    CompareFingerprint(String),
}

impl Config {
    /// Checks the version, the suite and the slot parameters, so that no key
    /// operation ever runs on unsupported or weak input.
    pub fn decode(bytes: &[u8]) -> Result<Config, FormatError> {
        let mut f = cbor::decode(bytes)?;
        let format_version = f.int()?;
        if format_version != FORMAT_VERSION {
            return Err(FormatError::UnknownVersion(format_version));
        }
        let vault_id = f.array()?;
        let suite_id = f.int()?;
        let suite = Suite::from_id(suite_id)?;
        let cfg = Config {
            format_version,
            vault_id,
            suite_id,
            epoch: f.int()?,
            seq: f.int()?,
            prev_hash: f.optional_array()?,
            shorten_threshold: f.int()?,
            padding: f.bool()?,
            members: decode_list(f.nested()?, |f| decode_member(f.nested()?))?,
            wrapped_prev_roots: decode_list(f.nested()?, Fields::bytes)?,
            wrapped_name_key: f.bytes()?,
            signer: f.array()?,
            signature: f.bytes()?,
            mac: f.array()?,
        };
        f.finish()?;
        let mut ids: Vec<_> = cfg.members.iter().map(Member::id).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != cfg.members.len() || !cfg.has_valid_shape(suite) {
            return Err(FormatError::Malformed);
        }
        Ok(cfg)
    }

    /// Checks lengths and numbers that do not need any key.
    fn has_valid_shape(&self, suite: Suite) -> bool {
        let roots = &self.wrapped_prev_roots;
        let slots = self.members.iter().flat_map(|m| &m.slots);
        self.signature.len() == SIGNATURE_LEN
            && self.prev_hash.is_none() == (self.seq == 0)
            && THRESHOLD_RANGE.contains(&self.shorten_threshold)
            && roots.len() as u64 == u64::from(self.epoch)
            && roots.iter().all(|r| r.len() == sealed_len(suite, 32))
            && self.wrapped_name_key.len() == sealed_len(suite, 64)
            && slots.into_iter().all(|s| s.has_valid_shape(suite))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut fields = self.signed_fields();
        fields.push(cbor::bytes(&self.signature));
        fields.push(cbor::bytes(&self.mac));
        cbor::encode(fields)
    }

    /// SHA-256 of the signed fields and the signature. The MAC is left out: it
    /// cannot be checked without the root, so a device must not remember it.
    pub fn hash(&self) -> [u8; 32] {
        let mut fields = self.signed_fields();
        fields.push(cbor::bytes(&self.signature));
        Sha256::digest(cbor::encode(fields)).into()
    }

    /// Authenticates a configuration with an opened slot.
    pub fn open(&self, me: &SlotPayload) -> Result<Trust, FormatError> {
        if !self.members.iter().any(|m| m.matches(&me.identity)) {
            return Err(FormatError::NotAMember);
        }
        let signer = self.member(&self.signer)?;
        self.verify_signature(&signer.verifying_key)?;
        self.check_root(&me.root)?;
        if signer.matches(&me.identity) {
            return Ok(Trust::SignedBySelf);
        }
        Ok(Trust::CompareFingerprint(fingerprint(
            &signer.kem_public,
            &signer.verifying_key,
        )))
    }

    /// Root of the current or an earlier epoch, given the current root.
    pub fn epoch_root(&self, root: &Secret<32>, epoch: u32) -> Result<Secret<32>, FormatError> {
        if epoch > self.epoch {
            return Err(FormatError::EpochRollback);
        }
        let suite = Suite::from_id(self.suite_id)?;
        let mut current = Secret::from_bytes(*root.expose());
        for e in (epoch..self.epoch).rev() {
            let wrapped = self
                .wrapped_prev_roots
                .get(e as usize)
                .ok_or(FormatError::Malformed)?;
            let keys = derive_epoch_keys(&current, &self.vault_id, e + 1);
            let aad = prev_root_aad(&self.vault_id, e);
            current = unwrap_secret(&keys.epoch_chain, suite, &aad, wrapped)?;
        }
        Ok(current)
    }

    pub fn name_key(&self, root: &Secret<32>) -> Result<Secret<64>, FormatError> {
        let keys = derive_epoch_keys(root, &self.vault_id, self.epoch);
        unwrap_secret(
            &keys.epoch_chain,
            Suite::from_id(self.suite_id)?,
            &name_key_aad(&self.vault_id),
            &self.wrapped_name_key,
        )
    }

    fn member(&self, id: &[u8; 32]) -> Result<&Member, FormatError> {
        self.members
            .iter()
            .find(|m| m.id() == *id)
            .ok_or(FormatError::NotAMember)
    }

    fn signed_fields(&self) -> Vec<Value> {
        vec![
            self.format_version.into(),
            cbor::bytes(&self.vault_id),
            self.suite_id.into(),
            self.epoch.into(),
            self.seq.into(),
            self.prev_hash.map_or(Value::Null, |h| cbor::bytes(&h)),
            self.shorten_threshold.into(),
            self.padding.into(),
            Value::Array(self.members.iter().map(encode_member).collect()),
            Value::Array(
                self.wrapped_prev_roots
                    .iter()
                    .map(|w| cbor::bytes(w))
                    .collect(),
            ),
            cbor::bytes(&self.wrapped_name_key),
            cbor::bytes(&self.signer),
        ]
    }

    /// Whether `root` is the root of the current epoch.
    pub(crate) fn check_root(&self, root: &Secret<32>) -> Result<(), FormatError> {
        let mac = self.keyed_mac(root).verify_slice(&self.mac);
        mac.map_err(|_| FormatError::AuthFailed)
    }

    /// Whether a member of this configuration signed `other`.
    pub(crate) fn is_signer_of(&self, other: &Config) -> bool {
        self.member(&other.signer)
            .is_ok_and(|m| other.verify_signature(&m.verifying_key).is_ok())
    }

    fn verify_signature(&self, key: &VerifyingKey) -> Result<(), FormatError> {
        let message = cbor::encode(self.signed_fields());
        key.verify(LABEL_SIGN_CONFIG, &message, &self.signature)
    }

    /// HMAC-SHA-512 over the signed fields and the signature.
    fn keyed_mac(&self, root: &Secret<32>) -> Hmac<Sha512> {
        let keys = derive_epoch_keys(root, &self.vault_id, self.epoch);
        Hmac::<Sha512>::new_from_slice(keys.config_mac.expose())
            .expect("HMAC accepts any key length")
            .chain_update(cbor::encode(self.signed_fields()))
            .chain_update(&self.signature)
    }

    pub(crate) fn seal(mut self, identity: &Identity, root: &Secret<32>) -> Config {
        self.signer = identity.id();
        let message = cbor::encode(self.signed_fields());
        self.signature = identity.signing.sign(LABEL_SIGN_CONFIG, &message);
        self.mac = self.keyed_mac(root).finalize().into_bytes().into();
        self
    }
}

/// `padding` hides exact file sizes at a cost of up to 12 % more space. It
/// cannot be changed later.
pub fn create_vault(suite: Suite, padding: bool, first: Member, payload: &SlotPayload) -> Config {
    let mut vault_id = [0; 16];
    fill_random(&mut vault_id);
    let mut name_key = zeroize::Zeroizing::new([0; 64]);
    fill_random(&mut *name_key);
    let keys = derive_epoch_keys(&payload.root, &vault_id, 0);
    let aad = name_key_aad(&vault_id);
    Config {
        format_version: FORMAT_VERSION,
        vault_id,
        suite_id: suite.id(),
        epoch: 0,
        seq: 0,
        prev_hash: None,
        shorten_threshold: SHORTEN_THRESHOLD,
        padding,
        members: vec![first],
        wrapped_prev_roots: Vec::new(),
        wrapped_name_key: wrap_key(&keys.epoch_chain, suite, &aad, &*name_key),
        signer: [0; 32],
        signature: Vec::new(),
        mac: [0; 64],
    }
    .seal(&payload.identity, &payload.root)
}

pub fn add_member(cur: &Config, signer: &SlotPayload, new: Member) -> Result<Config, FormatError> {
    if cur.member(&new.id()).is_ok() {
        return Err(FormatError::InvalidSuccessor);
    }
    let mut next = cur.clone();
    next.members.push(new);
    Ok(seal_successor(cur, next, signer))
}

/// Replaces all ways in which the signer can open the storage, for example to
/// change a password. The other members are not affected.
///
/// Old versions of the configuration still open with the old password. If it
/// may be known to somebody, the member needs a new identity and the old one
/// has to be removed with [`rotate`].
pub fn replace_slots(
    cur: &Config,
    signer: &SlotPayload,
    slots: Vec<Slot>,
) -> Result<Config, FormatError> {
    let id = signer.identity.id();
    cur.member(&id)?;
    if slots.is_empty() {
        return Err(FormatError::InvalidSuccessor);
    }
    let suite = Suite::from_id(cur.suite_id)?;
    if !slots.iter().all(|s| s.has_valid_shape(suite)) {
        return Err(FormatError::Malformed);
    }
    let mut next = cur.clone();
    for member in next.members.iter_mut().filter(|m| m.id() == id) {
        member.slots.clone_from(&slots);
    }
    Ok(seal_successor(cur, next, signer))
}

/// Starts a new epoch without the members listed in `remove`. Returns the new
/// configuration and root. A member cannot remove themselves; an unknown id is
/// an error, so that a revocation never silently removes nobody.
pub fn rotate(
    cur: &Config,
    signer: &SlotPayload,
    remove: &[[u8; 32]],
) -> Result<(Config, Secret<32>), FormatError> {
    if remove.contains(&signer.identity.id()) {
        return Err(FormatError::InvalidSuccessor);
    }
    for id in remove {
        cur.member(id)?;
    }
    let suite = Suite::from_id(cur.suite_id)?;
    let name_key = cur.name_key(&signer.root)?;
    let mut root = zeroize::Zeroizing::new([0; 32]);
    fill_random(&mut *root);
    let root = Secret::from_bytes(*root);

    let mut next = cur.clone();
    next.epoch = cur
        .epoch
        .checked_add(1)
        .ok_or(FormatError::InvalidSuccessor)?;
    next.members.retain(|m| !remove.contains(&m.id()));
    for member in &mut next.members {
        for slot in &mut member.slots {
            slot.set_root(seal_root(suite, &member.kem_public, &root));
        }
    }
    let chain = derive_epoch_keys(&root, &cur.vault_id, next.epoch).epoch_chain;
    let aad = prev_root_aad(&cur.vault_id, cur.epoch);
    next.wrapped_prev_roots
        .push(wrap_key(&chain, suite, &aad, signer.root.expose()));
    let aad = name_key_aad(&cur.vault_id);
    next.wrapped_name_key = wrap_key(&chain, suite, &aad, name_key.expose());

    link(cur, &mut next);
    Ok((next.seal(&signer.identity, &root), root))
}

fn link(prev: &Config, next: &mut Config) {
    next.seq = prev.seq + 1;
    next.prev_hash = Some(prev.hash());
}

fn seal_successor(prev: &Config, mut next: Config, signer: &SlotPayload) -> Config {
    link(prev, &mut next);
    next.seal(&signer.identity, &signer.root)
}

/// Checks that `next` directly follows `prev` and was made by a member of it.
pub fn verify_successor(prev: &Config, next: &Config) -> Result<(), FormatError> {
    let same_storage = next.format_version == prev.format_version
        && next.vault_id == prev.vault_id
        && next.suite_id == prev.suite_id
        && next.shorten_threshold == prev.shorten_threshold
        && next.padding == prev.padding
        && prev.seq.checked_add(1) == Some(next.seq);
    if !same_storage {
        return Err(FormatError::InvalidSuccessor);
    }
    if next.prev_hash != Some(prev.hash()) {
        return Err(FormatError::Fork);
    }
    next.verify_signature(&prev.member(&next.signer)?.verifying_key)?;
    next.member(&next.signer)?;

    let epoch_valid = if next.epoch == prev.epoch {
        // Removing a member is only meaningful together with a new root.
        next.wrapped_prev_roots == prev.wrapped_prev_roots
            && next.wrapped_name_key == prev.wrapped_name_key
            && prev.members.iter().all(|m| next.member(&m.id()).is_ok())
    } else {
        prev.epoch.checked_add(1) == Some(next.epoch)
            // New members join in a separate version, where they are visible.
            && next.members.iter().all(|m| prev.member(&m.id()).is_ok())
            && next.wrapped_prev_roots.len() == prev.wrapped_prev_roots.len() + 1
            && next
                .wrapped_prev_roots
                .starts_with(&prev.wrapped_prev_roots)
    };
    if epoch_valid {
        Ok(())
    } else {
        Err(FormatError::InvalidSuccessor)
    }
}

/// Two different configurations made from the same predecessor.
pub fn detect_fork(a: &Config, b: &Config) -> bool {
    a.vault_id == b.vault_id && a.prev_hash == b.prev_hash && a.hash() != b.hash()
}

/// Last configuration this device accepted; stored outside the synced folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceState {
    pub vault_id: [u8; 16],
    pub epoch: u32,
    pub seq: u64,
    pub config_hash: [u8; 32],
    pub rejected: Rejected,
}

/// Branches a device has decided against, see [`crate::history`]: the hash of
/// the first version, and of the versions known then that a human has to judge.
pub type Rejected = BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>;

impl DeviceState {
    pub fn of(cfg: &Config) -> DeviceState {
        DeviceState {
            vault_id: cfg.vault_id,
            epoch: cfg.epoch,
            seq: cfg.seq,
            config_hash: cfg.hash(),
            rejected: Rejected::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(vec![
            STATE_VERSION.into(),
            cbor::bytes(&self.vault_id),
            self.epoch.into(),
            self.seq.into(),
            cbor::bytes(&self.config_hash),
            Value::Array(
                self.rejected
                    .iter()
                    .map(|(first, removed)| {
                        let removed = removed.iter().map(|id| cbor::bytes(id)).collect();
                        Value::Array(vec![cbor::bytes(first), Value::Array(removed)])
                    })
                    .collect(),
            ),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<DeviceState, FormatError> {
        let mut f = cbor::decode(bytes)?;
        if f.int::<u8>()? != STATE_VERSION {
            return Err(FormatError::Malformed);
        }
        let mut state = DeviceState {
            vault_id: f.array()?,
            epoch: f.int()?,
            seq: f.int()?,
            config_hash: f.array()?,
            rejected: Rejected::new(),
        };
        let mut list = f.nested()?;
        while !list.is_empty() {
            let mut item = list.nested()?;
            let first = item.array()?;
            let ids: Vec<[u8; 32]> = decode_list(item.nested()?, Fields::array)?;
            item.finish()?;
            let last = state.rejected.last_key_value();
            if last.is_some_and(|(last, _)| *last >= first) || !ids.is_sorted_by(|a, b| a < b) {
                return Err(FormatError::Malformed);
            }
            state.rejected.insert(first, ids.into_iter().collect());
        }
        f.finish()?;
        Ok(state)
    }
}

/// Checks only the order of versions. Use [`advance`] to also check that a
/// member made the new version.
fn accept(state: &DeviceState, next: &Config) -> Result<DeviceState, FormatError> {
    if next.vault_id != state.vault_id {
        return Err(FormatError::InvalidSuccessor);
    }
    if next.seq < state.seq {
        return Err(FormatError::EpochRollback);
    }
    if next.seq == state.seq {
        return if next.hash() == state.config_hash {
            Ok(state.clone())
        } else {
            Err(FormatError::Fork)
        };
    }
    if next.epoch < state.epoch {
        return Err(FormatError::EpochRollback);
    }
    if next.seq - state.seq > 1 {
        return Err(FormatError::MissingHistory);
    }
    if next.prev_hash != Some(state.config_hash) {
        return Err(FormatError::Fork);
    }
    Ok(DeviceState {
        rejected: state.rejected.clone(),
        ..DeviceState::of(next)
    })
}

/// Moves the device from the accepted configuration `current` to `next`.
pub fn advance(
    state: &DeviceState,
    current: &Config,
    next: &Config,
) -> Result<DeviceState, FormatError> {
    if current.hash() != state.config_hash {
        return Err(FormatError::InvalidSuccessor);
    }
    let new_state = accept(state, next)?;
    if new_state != *state {
        verify_successor(current, next)?;
    }
    Ok(new_state)
}

/// Checks that a current member signed the file header.
pub fn verify_file(cfg: &Config, h: &FileHeader, sig: &[u8]) -> Result<(), FormatError> {
    if h.suite.id() != cfg.suite_id {
        return Err(FormatError::UnknownSuite(h.suite.id()));
    }
    // A file from a future epoch means that `cfg` itself is out of date.
    if h.epoch > cfg.epoch {
        return Err(FormatError::EpochRollback);
    }
    verify_header(h, &cfg.vault_id, sig, &cfg.member(&h.signer)?.verifying_key)
}

fn name_key_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    [LABEL_NAME_KEY.as_bytes(), vault_id].concat()
}

fn prev_root_aad(vault_id: &[u8; 16], epoch: u32) -> Vec<u8> {
    [LABEL_PREV_ROOT.as_bytes(), vault_id, &epoch.to_be_bytes()].concat()
}

fn encode_member(m: &Member) -> Value {
    Value::Array(vec![
        cbor::bytes(&m.verifying_key.encode()),
        cbor::bytes(&m.kem_public.encode()),
        Value::Array(m.slots.iter().map(encode_slot).collect()),
    ])
}

fn decode_member(mut f: Fields) -> Result<Member, FormatError> {
    let member = Member {
        verifying_key: VerifyingKey::decode(&f.bytes()?)?,
        kem_public: KemPublicKey::decode(&f.bytes()?)?,
        slots: decode_list(f.nested()?, |f| decode_slot(f.nested()?))?,
    };
    f.finish()?;
    if member.slots.is_empty() {
        return Err(FormatError::Malformed);
    }
    Ok(member)
}

/// `[type, sealed root, type-specific fields...]`
pub(crate) fn encode_slot(slot: &Slot) -> Value {
    let (kind, root) = match slot {
        Slot::Password { root, .. } => (1, root),
        Slot::Recovery { root, .. } => (2, root),
        Slot::Keyfile { root, .. } => (3, root),
        Slot::Recipient { root } => (4, root),
    };
    let mut fields = vec![
        kind.into(),
        cbor::bytes(&root.kem_ct),
        cbor::bytes(&root.wrapped),
    ];
    match slot {
        Slot::Password {
            params, wrapped, ..
        } => fields.extend([
            cbor::bytes(wrapped),
            params.m_kib.into(),
            params.t.into(),
            params.p.into(),
            cbor::bytes(&params.salt),
        ]),
        Slot::Recovery { wrapped, .. } | Slot::Keyfile { wrapped, .. } => {
            fields.push(cbor::bytes(wrapped));
        }
        Slot::Recipient { .. } => {}
    }
    Value::Array(fields)
}

fn decode_slot(mut f: Fields) -> Result<Slot, FormatError> {
    let kind: u8 = f.int()?;
    let root = SealedRoot {
        kem_ct: f.bytes()?,
        wrapped: f.bytes()?,
    };
    let slot = match kind {
        1 => {
            let wrapped = f.bytes()?;
            let params = Argon2Params {
                m_kib: f.int()?,
                t: f.int()?,
                p: f.int()?,
                salt: f.array()?,
            };
            params.validate()?;
            Slot::Password {
                params,
                wrapped,
                root,
            }
        }
        2 => Slot::Recovery {
            wrapped: f.bytes()?,
            root,
        },
        3 => Slot::Keyfile {
            wrapped: f.bytes()?,
            root,
        },
        4 => Slot::Recipient { root },
        _ => return Err(FormatError::Malformed),
    };
    f.finish()?;
    Ok(slot)
}

fn decode_list<T>(
    mut items: Fields,
    read: impl Fn(&mut Fields) -> Result<T, FormatError>,
) -> Result<Vec<T>, FormatError> {
    let mut out = Vec::new();
    while !items.is_empty() {
        out.push(read(&mut items)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        entry::EntryKind,
        header::{merkle_root, sign_header},
        slots::{Argon2Params, open_recipient_slot, seal_password_slot},
    };

    const SUITE: Suite = Suite::Aes256Gcm;

    fn payload(root: &Secret<32>) -> SlotPayload {
        SlotPayload {
            root: Secret::from_bytes(*root.expose()),
            identity: Identity::generate(),
        }
    }

    fn recipient(identity: &Identity, root: &Secret<32>) -> Member {
        let (vk, kem) = (identity.signing.verifying_key(), identity.kem.public_key());
        Member::recipient(SUITE, vk, kem, root)
    }

    fn vault() -> (SlotPayload, Config) {
        let owner = payload(&Secret::random());
        let cfg = create_vault(
            SUITE,
            false,
            recipient(&owner.identity, &owner.root),
            &owner,
        );
        (owner, cfg)
    }

    /// A vault with a second member: (owner, other, configuration).
    fn shared() -> (SlotPayload, SlotPayload, Config) {
        let (owner, cfg) = vault();
        let other = payload(&owner.root);
        let cfg = add_member(&cfg, &owner, recipient(&other.identity, &owner.root)).unwrap();
        (owner, other, cfg)
    }

    fn id(p: &SlotPayload) -> [u8; 32] {
        p.identity.id()
    }

    fn signed_header(cfg: &Config, p: &SlotPayload, epoch: u32) -> (FileHeader, Vec<u8>) {
        let h = FileHeader {
            suite: SUITE,
            kind: EntryKind::File,
            epoch,
            file_id: [1; 16],
            parent_dir_id: [2; 16],
            enc_name_hash: [3; 32],
            version: 1,
            plain_len: 0,
            key_writes: 0,
            meta_enc: vec![],
            wrapped_file_key: vec![],
            merkle_root: merkle_root(&[]),
            signer: id(p),
        };
        let sig = sign_header(&h, &cfg.vault_id, &p.identity.signing);
        (h, sig)
    }

    #[test]
    fn encoding_roundtrip() {
        let (_, _, cfg) = shared();
        let bytes = cfg.encode();
        assert_eq!(Config::decode(&bytes).unwrap().encode(), bytes);
        assert_eq!(
            Config::decode(&bytes[..bytes.len() - 1]).err(),
            Some(FormatError::Malformed)
        );
    }

    #[test]
    fn unknown_suite_rejected() {
        let (_, mut cfg) = vault();
        cfg.suite_id = 3;
        assert_eq!(
            Config::decode(&cfg.encode()).err(),
            Some(FormatError::UnknownSuite(3))
        );
    }

    #[test]
    fn unknown_version_rejected() {
        let (_, mut cfg) = vault();
        cfg.format_version = 2;
        assert_eq!(
            Config::decode(&cfg.encode()).err(),
            Some(FormatError::UnknownVersion(2))
        );
    }

    #[test]
    fn weak_slot_rejected_on_decode() {
        let (owner, mut cfg) = vault();
        let params = Argon2Params {
            m_kib: 65_536,
            t: 3,
            p: 1,
            salt: [0; 16],
        };
        let mut slot = seal_password_slot(SUITE, "pw", None, params, &owner).unwrap();
        let Slot::Password { params, .. } = &mut slot else {
            unreachable!()
        };
        params.t = 2;
        cfg.members[0].slots = vec![slot];
        assert_eq!(
            Config::decode(&cfg.encode()).err(),
            Some(FormatError::WeakKdfParams)
        );
    }

    #[test]
    fn duplicate_member_rejected_on_decode() {
        let (_, mut cfg) = vault();
        cfg.members.push(cfg.members[0].clone());
        assert_eq!(
            Config::decode(&cfg.encode()).err(),
            Some(FormatError::Malformed)
        );
    }

    #[test]
    fn successor_must_be_signed_by_prev_member() {
        let (owner, cfg) = vault();
        let outsider = payload(&owner.root);
        let me = recipient(&outsider.identity, &owner.root);
        let next = add_member(&cfg, &outsider, me).unwrap();
        assert_eq!(verify_successor(&cfg, &next), Err(FormatError::NotAMember));
    }

    #[test]
    fn successor_links_hash() {
        let (_, other, cfg) = shared();
        let (next, _) = rotate(&cfg, &other, &[]).unwrap();
        assert_eq!(verify_successor(&cfg, &next), Ok(()));
        let mut bad = next.clone();
        bad.prev_hash = Some([0; 32]);
        assert_eq!(verify_successor(&cfg, &bad), Err(FormatError::Fork));
        let mut bad = next;
        bad.padding = !bad.padding;
        assert_eq!(
            verify_successor(&cfg, &bad),
            Err(FormatError::InvalidSuccessor)
        );
    }

    #[test]
    fn tampered_successor_rejected() {
        let (owner, cfg) = vault();
        let (mut next, _) = rotate(&cfg, &owner, &[]).unwrap();
        next.wrapped_name_key[0] ^= 1;
        assert_eq!(
            verify_successor(&cfg, &next),
            Err(FormatError::BadSignature)
        );
    }

    #[test]
    fn member_cannot_be_dropped_without_rotation() {
        let (owner, _, cfg) = shared();
        let mut next = cfg.clone();
        next.members.truncate(1);
        let next = seal_successor(&cfg, next, &owner);
        assert_eq!(
            verify_successor(&cfg, &next),
            Err(FormatError::InvalidSuccessor)
        );
    }

    /// Otherwise a member could redirect someone else's slot to their own key
    /// and keep receiving new roots after being revoked.
    #[test]
    fn kem_key_of_a_member_cannot_be_replaced() {
        let (_, other, cfg) = shared();
        let mut next = cfg.clone();
        next.members[0].kem_public = other.identity.kem.public_key();
        let next = seal_successor(&cfg, next, &other);
        assert_eq!(
            verify_successor(&cfg, &next),
            Err(FormatError::InvalidSuccessor)
        );

        let (mut next, root) = rotate(&cfg, &other, &[]).unwrap();
        next.members[0].kem_public = other.identity.kem.public_key();
        let next = next.seal(&other.identity, &root);
        assert_eq!(
            verify_successor(&cfg, &next),
            Err(FormatError::InvalidSuccessor)
        );
    }

    /// The MAC cannot be checked without the root, so it must not influence
    /// the identity of the configuration the device remembers.
    #[test]
    fn mac_does_not_change_the_chain() {
        let (owner, cfg) = vault();
        let (next, root) = rotate(&cfg, &owner, &[]).unwrap();
        let mut tampered = next.clone();
        tampered.mac[0] ^= 1;
        let state = advance(&DeviceState::of(&cfg), &cfg, &tampered).unwrap();
        assert_eq!(state, DeviceState::of(&next));
        let owner = SlotPayload {
            root,
            identity: owner.identity,
        };
        assert_eq!(tampered.open(&owner), Err(FormatError::AuthFailed));
        assert_eq!(next.open(&owner), Ok(Trust::SignedBySelf));
    }

    #[test]
    fn epoch_rollback_rejected() {
        let (owner, first) = vault();
        let (second, _) = rotate(&first, &owner, &[]).unwrap();
        let state = DeviceState::of(&second);
        assert_eq!(accept(&state, &first), Err(FormatError::EpochRollback));
        let mut lower_epoch = second.clone();
        lower_epoch.seq = second.seq + 1;
        lower_epoch.epoch = 0;
        assert_eq!(
            accept(&state, &lower_epoch),
            Err(FormatError::EpochRollback)
        );
        // Reopening the configuration already accepted is not a rollback.
        assert_eq!(accept(&state, &second), Ok(state));
    }

    #[test]
    fn foreign_vault_rejected() {
        let state = DeviceState::of(&vault().1);
        assert_eq!(
            accept(&state, &vault().1),
            Err(FormatError::InvalidSuccessor)
        );
    }

    #[test]
    fn fork_detected() {
        let (owner, other, base) = shared();
        let (a, _) = rotate(&base, &owner, &[]).unwrap();
        let (b, _) = rotate(&base, &other, &[]).unwrap();
        assert!(detect_fork(&a, &b));
        assert!(!detect_fork(&a, &a));
        assert!(!detect_fork(&base, &a));
        let state = accept(&DeviceState::of(&base), &a).unwrap();
        assert_eq!(accept(&state, &b), Err(FormatError::Fork));
    }

    #[test]
    fn fork_deeper_in_history_detected() {
        let (owner, other, base) = shared();
        let (a, _) = rotate(&base, &owner, &[]).unwrap();
        let (b, b_root) = rotate(&base, &other, &[]).unwrap();
        let other = SlotPayload {
            root: b_root,
            identity: other.identity,
        };
        let (b2, _) = rotate(&b, &other, &[]).unwrap();
        assert_eq!(accept(&DeviceState::of(&a), &b2), Err(FormatError::Fork));
    }

    #[test]
    fn gap_in_history_reported() {
        let (owner, c0) = vault();
        let (c1, root) = rotate(&c0, &owner, &[]).unwrap();
        let owner = SlotPayload {
            root,
            identity: owner.identity,
        };
        let (c2, _) = rotate(&c1, &owner, &[]).unwrap();
        assert_eq!(
            accept(&DeviceState::of(&c0), &c2),
            Err(FormatError::MissingHistory)
        );
    }

    #[test]
    fn advance_checks_signature() {
        let (owner, cfg) = vault();
        let state = DeviceState::of(&cfg);
        let (good, _) = rotate(&cfg, &owner, &[]).unwrap();
        assert_eq!(advance(&state, &cfg, &good), Ok(DeviceState::of(&good)));
        let mut bad = good;
        bad.signature[0] ^= 1;
        assert_eq!(advance(&state, &cfg, &bad), Err(FormatError::BadSignature));
    }

    #[test]
    fn rotation_keeps_old_data_readable() {
        let (owner, c0) = vault();
        let (c1, r1) = rotate(&c0, &owner, &[]).unwrap();
        let owner1 = open_recipient_slot(SUITE, &owner.identity, &c1.members[0].slots[0]).unwrap();
        assert_eq!(owner1.root.expose(), r1.expose());
        let (c2, r2) = rotate(&c1, &owner1, &[]).unwrap();
        assert_eq!(c2.epoch_root(&r2, 2).unwrap().expose(), r2.expose());
        assert_eq!(c2.epoch_root(&r2, 1).unwrap().expose(), r1.expose());
        assert_eq!(c2.epoch_root(&r2, 0).unwrap().expose(), owner.root.expose());
        assert_eq!(
            c2.epoch_root(&r2, 3).err(),
            Some(FormatError::EpochRollback)
        );
    }

    #[test]
    fn password_slot_survives_rotation_by_another_member() {
        let (owner, other, mut base) = shared();
        let params = Argon2Params {
            m_kib: 65_536,
            t: 3,
            p: 1,
            salt: [0; 16],
        };
        base.members[0].slots =
            vec![seal_password_slot(SUITE, "pw", None, params, &owner).unwrap()];
        let (next, root) = rotate(&base, &other, &[]).unwrap();
        let opened =
            crate::slots::open_password_slot(SUITE, "pw", None, &next.members[0].slots[0]).unwrap();
        assert_eq!(opened.root.expose(), root.expose());
    }

    #[test]
    fn revoked_member_cannot_open_new_epoch() {
        let (owner, other, cfg) = shared();
        let (next, _) = rotate(&cfg, &owner, &[id(&other)]).unwrap();
        assert_eq!(verify_successor(&cfg, &next), Ok(()));
        assert_eq!(next.members.len(), 1);
        assert_eq!(
            open_recipient_slot(SUITE, &other.identity, &next.members[0].slots[0]).err(),
            Some(FormatError::AuthFailed)
        );
        assert_eq!(next.open(&other).err(), Some(FormatError::NotAMember));
    }

    #[test]
    fn revoked_signature_rejected() {
        let (owner, other, cfg) = shared();
        let (h, sig) = signed_header(&cfg, &other, 0);
        assert_eq!(verify_file(&cfg, &h, &sig), Ok(()));
        let (next, _) = rotate(&cfg, &owner, &[id(&other)]).unwrap();
        assert_eq!(verify_file(&next, &h, &sig), Err(FormatError::NotAMember));
    }

    #[test]
    fn old_epoch_write_rejected() {
        let (owner, other, cfg) = shared();
        let (next, _) = rotate(&cfg, &owner, &[id(&other)]).unwrap();
        let (h, sig) = signed_header(&cfg, &other, 0);
        assert!(h.epoch < next.epoch);
        assert_eq!(verify_file(&next, &h, &sig), Err(FormatError::NotAMember));
        // A remaining member's old file stays valid.
        let (h, sig) = signed_header(&cfg, &owner, 0);
        assert_eq!(verify_file(&next, &h, &sig), Ok(()));
    }

    #[test]
    fn name_key_survives_rotation() {
        let (owner, cfg) = vault();
        let (next, root) = rotate(&cfg, &owner, &[]).unwrap();
        assert_eq!(
            cfg.name_key(&owner.root).unwrap().expose(),
            next.name_key(&root).unwrap().expose()
        );
    }

    #[test]
    fn first_open_reports_trust() {
        let (owner, other, cfg) = shared();
        assert_eq!(cfg.open(&owner), Ok(Trust::SignedBySelf));
        let expected = fingerprint(
            &owner.identity.kem.public_key(),
            &owner.identity.signing.verifying_key(),
        );
        assert_eq!(cfg.open(&other), Ok(Trust::CompareFingerprint(expected)));
    }

    #[test]
    fn open_rejects_bad_mac() {
        let (owner, mut cfg) = vault();
        cfg.mac[0] ^= 1;
        assert_eq!(cfg.open(&owner), Err(FormatError::AuthFailed));
    }

    /// Applies `change` to a valid rotation and signs the result again.
    fn changed_rotation(change: impl Fn(&mut Config)) -> Result<(), FormatError> {
        let (owner, _, c0) = shared();
        let (c1, r1) = rotate(&c0, &owner, &[]).unwrap();
        let owner = SlotPayload {
            root: r1,
            identity: owner.identity,
        };
        let (mut c2, r2) = rotate(&c1, &owner, &[]).unwrap();
        change(&mut c2);
        verify_successor(&c1, &c2.seal(&owner.identity, &r2))
    }

    /// The same for a change that keeps the epoch.
    fn changed_addition(change: impl Fn(&mut Config)) -> Result<(), FormatError> {
        let (owner, cfg) = vault();
        let new = recipient(&Identity::generate(), &owner.root);
        let mut next = add_member(&cfg, &owner, new).unwrap();
        change(&mut next);
        verify_successor(&cfg, &next.seal(&owner.identity, &owner.root))
    }

    #[test]
    fn successor_rules_are_enforced() {
        const INVALID: Result<(), FormatError> = Err(FormatError::InvalidSuccessor);
        assert_eq!(changed_rotation(|_| {}), Ok(()));
        assert_eq!(changed_rotation(|c| c.format_version += 1), INVALID);
        assert_eq!(changed_rotation(|c| c.vault_id[0] ^= 1), INVALID);
        assert_eq!(changed_rotation(|c| c.suite_id = 2), INVALID);
        assert_eq!(changed_rotation(|c| c.shorten_threshold += 1), INVALID);
        assert_eq!(changed_rotation(|c| c.padding = true), INVALID);
        assert_eq!(changed_rotation(|c| c.seq += 1), INVALID);
        assert_eq!(changed_rotation(|c| c.epoch += 1), INVALID);
        let extra_root = |c: &mut Config| c.wrapped_prev_roots.push(vec![]);
        assert_eq!(changed_rotation(extra_root), INVALID);
        assert_eq!(
            changed_rotation(|c| c.wrapped_prev_roots[0][0] ^= 1),
            INVALID
        );
        let drop_signer = |c: &mut Config| drop(c.members.remove(0));
        assert_eq!(changed_rotation(drop_signer), Err(FormatError::NotAMember));

        assert_eq!(changed_addition(|_| {}), Ok(()));
        assert_eq!(changed_addition(extra_root), INVALID);
        assert_eq!(changed_addition(|c| c.wrapped_name_key[0] ^= 1), INVALID);
    }

    #[test]
    fn open_checks_signature_even_if_the_mac_is_valid() {
        let (owner, mut cfg) = vault();
        cfg.signature[0] ^= 1;
        cfg.mac = cfg.keyed_mac(&owner.root).finalize().into_bytes().into();
        assert_eq!(cfg.open(&owner), Err(FormatError::BadSignature));
    }

    #[test]
    fn open_requires_own_kem_key() {
        let (owner, mut cfg) = vault();
        cfg.members[0].kem_public = Identity::generate().kem.public_key();
        let cfg = cfg.seal(&owner.identity, &owner.root);
        assert_eq!(cfg.open(&owner), Err(FormatError::NotAMember));
    }

    #[test]
    fn advance_requires_the_accepted_configuration() {
        let (owner, c0) = vault();
        let (c1, _) = rotate(&c0, &owner, &[]).unwrap();
        assert_eq!(
            advance(&DeviceState::of(&c1), &c0, &c1),
            Err(FormatError::InvalidSuccessor)
        );
    }

    #[test]
    fn file_must_match_suite_and_known_epoch() {
        let (owner, cfg) = vault();
        let (h, sig) = signed_header(&cfg, &owner, 1);
        assert_eq!(verify_file(&cfg, &h, &sig), Err(FormatError::EpochRollback));
        let (mut h, _) = signed_header(&cfg, &owner, 0);
        h.suite = Suite::XChaCha20Poly1305;
        let sig = sign_header(&h, &cfg.vault_id, &owner.identity.signing);
        assert_eq!(
            verify_file(&cfg, &h, &sig),
            Err(FormatError::UnknownSuite(2))
        );
    }

    #[test]
    fn rotation_rejects_bad_removals() {
        let (owner, _, cfg) = shared();
        assert_eq!(
            rotate(&cfg, &owner, &[id(&owner)]).err(),
            Some(FormatError::InvalidSuccessor)
        );
        // A revocation that removes nobody must not look successful.
        assert_eq!(
            rotate(&cfg, &owner, &[[0; 32]]).err(),
            Some(FormatError::NotAMember)
        );
    }

    #[test]
    fn member_cannot_be_added_twice() {
        let (owner, other, cfg) = shared();
        let again = recipient(&other.identity, &owner.root);
        assert_eq!(
            add_member(&cfg, &owner, again).err(),
            Some(FormatError::InvalidSuccessor)
        );
    }

    #[test]
    fn member_without_slots_rejected_on_decode() {
        let (_, mut cfg) = vault();
        cfg.members[0].slots.clear();
        assert_eq!(
            Config::decode(&cfg.encode()).err(),
            Some(FormatError::Malformed)
        );
    }

    /// All ways one person opens the storage belong to one member, so they are
    /// rotated and revoked together.
    #[test]
    fn slots_of_one_member_share_their_fate() {
        use crate::slots::{open_recovery_slot, seal_recovery_slot};
        let (owner, other, mut cfg) = shared();
        let key = Secret::random();
        cfg.members[1]
            .slots
            .push(seal_recovery_slot(SUITE, &key, &other));
        let cfg = cfg.seal(&owner.identity, &owner.root);

        let (kept, root) = rotate(&cfg, &owner, &[]).unwrap();
        let slots = &kept.members[1].slots;
        let by_key = open_recovery_slot(SUITE, &key, &slots[1]).unwrap();
        assert_eq!(by_key.root.expose(), root.expose());
        let by_identity = open_recipient_slot(SUITE, &other.identity, &slots[0]).unwrap();
        assert_eq!(by_identity.root.expose(), root.expose());

        let (revoked, _) = rotate(&cfg, &owner, &[id(&other)]).unwrap();
        for slot in revoked.members.iter().flat_map(|m| &m.slots) {
            assert!(open_recovery_slot(SUITE, &key, slot).is_err());
            assert!(open_recipient_slot(SUITE, &other.identity, slot).is_err());
        }
    }

    /// A slot planted in someone else's entry gives nothing after revocation:
    /// roots are sealed to the key of the entry, not to the key in the slot.
    #[test]
    fn slot_planted_in_another_entry_does_not_survive_revocation() {
        use crate::slots::{open_recovery_slot, seal_recovery_slot};
        let (owner, mallory, cfg) = shared();
        let key = Secret::random();
        let mut planted = cfg.clone();
        let slot = seal_recovery_slot(SUITE, &key, &mallory);
        assert!(open_recovery_slot(SUITE, &key, &slot).is_ok());
        planted.members[0].slots.push(slot);
        let planted = seal_successor(&cfg, planted, &mallory);
        assert_eq!(verify_successor(&cfg, &planted), Ok(()));

        let (next, _) = rotate(&planted, &owner, &[id(&mallory)]).unwrap();
        assert_eq!(next.members[0].slots.len(), 2);
        for slot in &next.members[0].slots {
            assert!(open_recovery_slot(SUITE, &key, slot).is_err());
            assert!(open_recipient_slot(SUITE, &mallory.identity, slot).is_err());
        }
    }

    /// Removing a member and adding them back with another KEM key must not
    /// pass for the same member, or the attacker keeps receiving new roots.
    #[test]
    fn same_signing_key_with_another_kem_key_is_another_member() {
        let (owner, mallory, cfg) = shared();
        let (removed, root) = rotate(&cfg, &mallory, &[id(&owner)]).unwrap();
        let mallory = SlotPayload {
            root,
            identity: mallory.identity,
        };
        let vk = owner.identity.signing.verifying_key();
        let kem = mallory.identity.kem.public_key();
        let fake = Member::recipient(SUITE, vk, kem, &mallory.root);
        let back = add_member(&removed, &mallory, fake).unwrap();
        assert_ne!(back.members[1].id(), id(&owner));
        let (h, sig) = signed_header(&cfg, &owner, 0);
        assert_eq!(verify_file(&cfg, &h, &sig), Ok(()));
        assert_eq!(verify_file(&back, &h, &sig), Err(FormatError::NotAMember));
    }

    #[test]
    fn rotation_cannot_add_members() {
        let (owner, cfg) = vault();
        let (mut next, root) = rotate(&cfg, &owner, &[]).unwrap();
        next.members.push(recipient(&Identity::generate(), &root));
        assert_eq!(
            verify_successor(&cfg, &next.seal(&owner.identity, &root)),
            Err(FormatError::InvalidSuccessor)
        );
    }

    #[test]
    fn file_signed_with_another_members_key_rejected() {
        let (owner, other, cfg) = shared();
        let (mut h, _) = signed_header(&cfg, &other, 0);
        h.signer = id(&owner);
        let sig = sign_header(&h, &cfg.vault_id, &other.identity.signing);
        assert_eq!(verify_file(&cfg, &h, &sig), Err(FormatError::BadSignature));
    }

    /// What `decode` says about a valid rotated configuration after `change`.
    fn decode_changed(change: impl Fn(&mut Config)) -> Option<FormatError> {
        let (owner, cfg) = vault();
        let (mut cfg, _) = rotate(&cfg, &owner, &[]).unwrap();
        change(&mut cfg);
        Config::decode(&cfg.encode()).err()
    }

    #[test]
    fn decode_rejects_impossible_fields() {
        const MALFORMED: Option<FormatError> = Some(FormatError::Malformed);
        assert_eq!(decode_changed(|_| {}), None);
        assert_eq!(decode_changed(|c| c.signature.truncate(1)), MALFORMED);
        assert_eq!(decode_changed(|c| c.prev_hash = None), MALFORMED);
        assert_eq!(decode_changed(|c| c.seq = 0), MALFORMED);
        assert_eq!(decode_changed(|c| c.epoch = 2), MALFORMED);
        assert_eq!(decode_changed(|c| c.shorten_threshold = 42), MALFORMED);
        assert_eq!(decode_changed(|c| c.shorten_threshold = 251), MALFORMED);
        assert_eq!(decode_changed(|c| c.shorten_threshold = 43), None);
        assert_eq!(decode_changed(|c| c.shorten_threshold = 250), None);
        assert_eq!(decode_changed(|c| c.wrapped_name_key.push(0)), MALFORMED);
        assert_eq!(
            decode_changed(|c| c.wrapped_prev_roots[0].push(0)),
            MALFORMED
        );
    }

    #[test]
    fn decode_rejects_slots_of_wrong_length() {
        use crate::slots::seal_recovery_slot;
        let (owner, mut cfg) = vault();
        let good = seal_recovery_slot(SUITE, &Secret::random(), &owner);
        let changes: [fn(&mut Vec<u8>, &mut SealedRoot); 3] = [
            |identity, _| identity.push(0),
            |_, root| root.kem_ct.push(0),
            |_, root| root.wrapped.push(0),
        ];
        for change in changes {
            let mut slot = good.clone();
            let Slot::Recovery { wrapped, root } = &mut slot else {
                unreachable!()
            };
            change(wrapped, root);
            cfg.members[0].slots = vec![slot];
            assert_eq!(
                Config::decode(&cfg.encode()).err(),
                Some(FormatError::Malformed)
            );
        }
    }

    #[test]
    fn password_can_be_changed() {
        use crate::slots::{open_password_slot, open_recovery_slot, seal_recovery_slot};
        let params = || Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [1; 16],
        };
        let password = |text: &str, me: &SlotPayload| {
            seal_password_slot(SUITE, text, None, params(), me).unwrap()
        };
        let (owner, other, cfg) = shared();
        let recovery = Secret::random();
        let kept = seal_recovery_slot(SUITE, &recovery, &owner);
        let old = replace_slots(&cfg, &owner, vec![password("old", &owner), kept.clone()]).unwrap();
        let new = replace_slots(&old, &owner, vec![password("new", &owner), kept]).unwrap();
        assert_eq!(verify_successor(&cfg, &old), Ok(()));
        assert_eq!(verify_successor(&old, &new), Ok(()));

        let slots = &new.member(&id(&owner)).unwrap().slots;
        assert!(open_password_slot(SUITE, "old", None, &slots[0]).is_err());
        assert!(open_password_slot(SUITE, "new", None, &slots[0]).is_ok());
        assert!(open_recovery_slot(SUITE, &recovery, &slots[1]).is_ok());
        let theirs = |c: &Config| c.member(&id(&other)).unwrap().slots.clone();
        assert_eq!(theirs(&new), theirs(&cfg));
    }

    #[test]
    fn slot_replacement_is_validated() {
        let (owner, cfg) = vault();
        let replace = |slots| replace_slots(&cfg, &owner, slots).err();
        assert_eq!(replace(vec![]), Some(FormatError::InvalidSuccessor));
        let mut bad = cfg.members[0].slots[0].clone();
        let Slot::Recipient { root } = &mut bad else {
            unreachable!()
        };
        root.wrapped.pop();
        assert_eq!(replace(vec![bad]), Some(FormatError::Malformed));
        let stranger = payload(&owner.root);
        let slots = cfg.members[0].slots.clone();
        assert_eq!(
            replace_slots(&cfg, &stranger, slots).err(),
            Some(FormatError::NotAMember)
        );
    }

    #[test]
    fn device_state_roundtrip() {
        let (_, cfg) = vault();
        let mut state = DeviceState::of(&cfg);
        let ids = |list: &[u8]| list.iter().map(|b| [*b; 32]).collect();
        state.rejected.insert([3; 32], ids(&[7, 8]));
        state.rejected.insert([4; 32], ids(&[]));
        let bytes = state.encode();
        assert_eq!(DeviceState::decode(&bytes), Ok(state));
        assert!(DeviceState::decode(b"").is_err());
        let replace = |from: u8, to: u8| {
            let mut bytes = bytes.clone();
            let at = bytes.windows(32).position(|w| w == [from; 32]).unwrap();
            bytes[at..at + 32].fill(to);
            DeviceState::decode(&bytes)
        };
        assert!(replace(3, 2).is_ok());
        assert_eq!(replace(3, 5), Err(FormatError::Malformed));
        assert_eq!(replace(7, 9), Err(FormatError::Malformed));
        assert_eq!(replace(7, 8), Err(FormatError::Malformed));
    }
}
