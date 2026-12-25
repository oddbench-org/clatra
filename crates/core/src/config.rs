//! Storage configuration: members, epochs and the signed version chain. That is
//! the earlier form, which no program uses any more; see [`crate::people`].

use std::{collections::BTreeMap, ops::RangeInclusive};

use hkdf::hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};

use crate::{
    access::{Access, RootKeys, change_of_epoch},
    aead::{seal, sealed_len},
    cbor::{Reader, Writer},
    header::{SIGNATURE_LEN, VerifyingKey},
    identity::seal_root,
    keys::{derive_epoch_keys, unwrap_secret},
    names::SHORTEN_THRESHOLD,
    slots::{
        Argon2Params, Identity, KemPublicKey, SealedRoot, Slot, SlotPayload, fingerprint,
        member_id, seal_recipient_slot,
    },
    types::{FormatError, SUITE, Secret, check_suite, fill_random},
};

pub const FORMAT_VERSION: u16 = 1;

/// All but the signature and the MAC.
const SIGNED_FIELDS: usize = 12;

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
        verifying_key: VerifyingKey,
        kem_public: KemPublicKey,
        root: &Secret<32>,
    ) -> Member {
        Member {
            slots: vec![seal_recipient_slot(&kem_public, root)],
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
    pub epoch: u32,
    /// Grows by one with every configuration version.
    pub seq: u64,
    /// `None` only in the first version.
    pub prev_hash: Option<[u8; 32]>,
    /// Has to be in [`THRESHOLD_RANGE`] and to stay as it is,
    /// but does nothing. Names keep to [`SHORTEN_THRESHOLD`].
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
        let mut f = Reader::new(bytes);
        let fields = f.array()?;
        // It has no version at all.
        if fields == 0 {
            return Err(FormatError::Malformed);
        }
        let format_version = f.uint()?;
        if format_version != FORMAT_VERSION {
            return Err(FormatError::UnknownVersion(format_version));
        }
        let vault_id = *f.fixed()?;
        check_suite(f.uint()?)?;
        // Only now: another version can have another number of them.
        if fields != SIGNED_FIELDS + 2 {
            return Err(FormatError::Malformed);
        }
        let cfg = Config {
            format_version,
            vault_id,
            epoch: f.uint()?,
            seq: f.uint()?,
            prev_hash: f.optional(Reader::fixed)?.copied(),
            shorten_threshold: f.uint()?,
            padding: f.boolean()?,
            members: decode_list(&mut f, decode_member)?,
            wrapped_prev_roots: decode_list(&mut f, decode_prev_root)?,
            wrapped_name_key: f.bytes()?.to_vec(),
            signer: *f.fixed()?,
            signature: f.bytes()?.to_vec(),
            mac: *f.fixed()?,
        };
        f.end()?;
        let mut ids: Vec<_> = cfg.members.iter().map(Member::id).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != cfg.members.len() || !cfg.has_valid_shape() {
            return Err(FormatError::Malformed);
        }
        Ok(cfg)
    }

    /// Checks lengths and numbers that do not need any key. Those of slots and
    /// earlier roots are checked where they are read.
    fn has_valid_shape(&self) -> bool {
        self.signature.len() == SIGNATURE_LEN
            && self.prev_hash.is_none() == (self.seq == 0)
            && THRESHOLD_RANGE.contains(&self.shorten_threshold)
            && self.wrapped_prev_roots.len() as u64 == u64::from(self.epoch)
            && self.wrapped_name_key.len() == sealed_len(64)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = self.signed_fields(SIGNED_FIELDS + 2);
        w.bytes(&self.signature).bytes(&self.mac).finish()
    }

    /// SHA-256 of the signed fields and the signature. The MAC is left out: it
    /// cannot be checked without the root, so a device must not remember it.
    pub fn hash(&self) -> [u8; 32] {
        let mut w = self.signed_fields(SIGNED_FIELDS + 1);
        Sha256::digest(w.bytes(&self.signature).finish()).into()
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
        let mut current = Secret::from_bytes(*root.expose());
        for e in (epoch..self.epoch).rev() {
            current = self.root_before(&current, e)?;
        }
        Ok(current)
    }

    /// Root of `epoch`, given the root of the next one.
    fn root_before(&self, next: &Secret<32>, epoch: u32) -> Result<Secret<32>, FormatError> {
        let wrapped = self.wrapped_prev_roots.get(epoch as usize);
        let wrapped = wrapped.ok_or(FormatError::Malformed)?;
        let keys = derive_epoch_keys(next, &self.vault_id, epoch + 1);
        let aad = prev_root_aad(&self.vault_id, epoch);
        unwrap_secret(&keys.epoch_chain, &aad, wrapped)
    }

    pub fn name_key(&self, root: &Secret<32>) -> Result<Secret<64>, FormatError> {
        let keys = derive_epoch_keys(root, &self.vault_id, self.epoch);
        unwrap_secret(
            &keys.epoch_chain,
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

    /// The beginning of an array of `len` fields: the signed ones.
    fn signed_fields(&self, len: usize) -> Writer {
        let mut w = Writer::default();
        w.array(len)
            .uint(self.format_version)
            .bytes(&self.vault_id)
            .uint(SUITE)
            .uint(self.epoch)
            .uint(self.seq)
            .optional(self.prev_hash.as_ref(), |w, h| w.bytes(h))
            .uint(self.shorten_threshold)
            .boolean(self.padding)
            .list(self.members.iter(), encode_member)
            .list(self.wrapped_prev_roots.iter(), |w, root| w.bytes(root))
            .bytes(&self.wrapped_name_key)
            .bytes(&self.signer);
        w
    }

    /// Whether `root` is the root of the current epoch.
    fn check_root(&self, root: &Secret<32>) -> Result<(), FormatError> {
        let mac = self.keyed_mac(root).verify_slice(&self.mac);
        mac.map_err(|_| FormatError::AuthFailed)
    }

    /// Whether a member of this configuration signed `other`.
    pub(crate) fn is_signer_of(&self, other: &Config) -> bool {
        self.member(&other.signer)
            .is_ok_and(|m| other.verify_signature(&m.verifying_key).is_ok())
    }

    fn verify_signature(&self, key: &VerifyingKey) -> Result<(), FormatError> {
        let message = self.signed_fields(SIGNED_FIELDS).finish();
        key.verify(LABEL_SIGN_CONFIG, &message, &self.signature)
    }

    /// HMAC-SHA-512 over the signed fields and the signature.
    fn keyed_mac(&self, root: &Secret<32>) -> Hmac<Sha512> {
        let keys = derive_epoch_keys(root, &self.vault_id, self.epoch);
        Hmac::<Sha512>::new_from_slice(keys.config_mac.expose())
            .expect("HMAC accepts any key length")
            .chain_update(self.signed_fields(SIGNED_FIELDS).finish())
            .chain_update(&self.signature)
    }

    pub(crate) fn seal(mut self, identity: &Identity, root: &Secret<32>) -> Config {
        self.signer = identity.id();
        let message = self.signed_fields(SIGNED_FIELDS).finish();
        self.signature = identity.signing.sign(LABEL_SIGN_CONFIG, &message);
        self.mac = self.keyed_mac(root).finalize().into_bytes().into();
        self
    }
}

/// `padding` hides exact file sizes at a cost of up to 12 % more space. It
/// cannot be changed later.
pub fn create_vault(padding: bool, first: Member, payload: &SlotPayload) -> Config {
    let mut vault_id = [0; 16];
    fill_random(&mut vault_id);
    let mut name_key = zeroize::Zeroizing::new([0; 64]);
    fill_random(&mut *name_key);
    let keys = derive_epoch_keys(&payload.root, &vault_id, 0);
    let aad = name_key_aad(&vault_id);
    Config {
        format_version: FORMAT_VERSION,
        vault_id,
        epoch: 0,
        seq: 0,
        prev_hash: None,
        shorten_threshold: SHORTEN_THRESHOLD as u16,
        padding,
        members: vec![first],
        wrapped_prev_roots: Vec::new(),
        wrapped_name_key: seal(&keys.epoch_chain, &aad, &*name_key),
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
/// The old password is not shut out by this: old versions of the configuration
/// still open with it and give the identity, which opens later versions too.
/// If it may be known to somebody, the member needs a new identity and the old
/// one has to be removed with [`rotate`].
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
    if !slots.iter().all(|s| s.has_valid_shape()) {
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
            slot.set_root(seal_root(&member.kem_public, &root));
        }
    }
    let chain = derive_epoch_keys(&root, &cur.vault_id, next.epoch).epoch_chain;
    let aad = prev_root_aad(&cur.vault_id, cur.epoch);
    next.wrapped_prev_roots
        .push(seal(&chain, &aad, signer.root.expose()));
    let aad = name_key_aad(&cur.vault_id);
    next.wrapped_name_key = seal(&chain, &aad, name_key.expose());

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

/// Last configuration this device accepted; stored outside the synced folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceState {
    pub vault_id: [u8; 16],
    pub epoch: u32,
    pub seq: u64,
    pub config_hash: [u8; 32],
}

impl DeviceState {
    pub fn of(cfg: &Config) -> DeviceState {
        DeviceState {
            vault_id: cfg.vault_id,
            epoch: cfg.epoch,
            seq: cfg.seq,
            config_hash: cfg.hash(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        Writer::default()
            .array(5)
            .uint(STATE_VERSION)
            .bytes(&self.vault_id)
            .uint(self.epoch)
            .uint(self.seq)
            .bytes(&self.config_hash)
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<DeviceState, FormatError> {
        let mut f = Reader::new(bytes);
        f.array_of(5)?;
        if f.uint::<u8>()? != STATE_VERSION {
            return Err(FormatError::Malformed);
        }
        let state = DeviceState {
            vault_id: *f.fixed()?,
            epoch: f.uint()?,
            seq: f.uint()?,
            config_hash: *f.fixed()?,
        };
        f.end()?;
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
    Ok(DeviceState::of(next))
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

/// What a configuration and its root answer to entries and files.
pub struct EpochAccess {
    storage_id: [u8; 16],
    padding: bool,
    name_key: Secret<64>,
    members: BTreeMap<[u8; 32], VerifyingKey>,
    former: BTreeMap<[u8; 32], VerifyingKey>,
    /// Item `e` is the root of epoch `e`.
    roots: Vec<RootKeys>,
}

impl EpochAccess {
    /// `root` is that of the current epoch; another one is `AuthFailed`.
    pub fn new(cfg: &Config, root: &Secret<32>) -> Result<EpochAccess, FormatError> {
        // Also tells a configuration that was changed after it was made.
        cfg.check_root(root)?;
        let name_key = cfg.name_key(root)?;
        let keys = |root: &_, epoch| RootKeys::of(root, &cfg.vault_id, change_of_epoch(epoch));
        // With room for all: a list that grows leaves the keys behind in the
        // memory that it gives back.
        let mut roots = Vec::with_capacity(cfg.epoch as usize + 1);
        roots.push(keys(root, cfg.epoch));
        let mut next = Secret::from_bytes(*root.expose());
        for epoch in (0..cfg.epoch).rev() {
            // Whoever started an epoch may have wrapped something else than
            // the root before it. Keys that open nothing take its place:
            // the entries under it are damaged, not from the future.
            next = cfg
                .root_before(&next, epoch)
                .unwrap_or_else(|_| Secret::random());
            roots.push(keys(&next, epoch));
        }
        roots.reverse();
        Ok(EpochAccess::of(cfg, name_key, roots))
    }

    fn of(cfg: &Config, name_key: Secret<64>, roots: Vec<RootKeys>) -> EpochAccess {
        let members = cfg.members.iter();
        EpochAccess {
            storage_id: cfg.vault_id,
            padding: cfg.padding,
            name_key,
            members: members.map(|m| (m.id(), m.verifying_key.clone())).collect(),
            former: BTreeMap::new(),
            roots,
        }
    }

    /// Everybody who was a member before; it does not matter if some still
    /// are. The configuration itself does not say who.
    pub fn set_former(&mut self, former: BTreeMap<[u8; 32], VerifyingKey>) {
        self.former = former;
    }

    /// The root to write under: that of the current epoch.
    pub fn current_root(&self) -> &RootKeys {
        self.roots.last().expect("every epoch has a root")
    }
}

impl Access for EpochAccess {
    fn storage_id(&self) -> &[u8; 16] {
        &self.storage_id
    }

    fn padding(&self) -> bool {
        self.padding
    }

    fn name_key(&self) -> &Secret<64> {
        &self.name_key
    }

    fn keys_of(&self, signer: &[u8; 32]) -> Option<&VerifyingKey> {
        let member = self.members.get(signer);
        member.or_else(|| self.former.get(signer))
    }

    /// Nothing by a former member counts until a member has signed it again,
    /// whatever the entry is.
    fn counts(&self, signer: &[u8; 32], _header: &[u8; 32]) -> bool {
        self.members.contains_key(signer)
    }

    fn root(&self, change: &[u8; 32]) -> Option<&RootKeys> {
        self.roots.iter().find(|root| root.change == *change)
    }
}

fn name_key_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    [LABEL_NAME_KEY.as_bytes(), vault_id].concat()
}

fn prev_root_aad(vault_id: &[u8; 16], epoch: u32) -> Vec<u8> {
    [LABEL_PREV_ROOT.as_bytes(), vault_id, &epoch.to_be_bytes()].concat()
}

fn encode_member<'a>(w: &'a mut Writer, m: &Member) -> &'a mut Writer {
    w.array(3)
        .bytes(&m.verifying_key.encode())
        .bytes(&m.kem_public.encode())
        .list(m.slots.iter(), encode_slot)
}

fn decode_member(f: &mut Reader) -> Result<Member, FormatError> {
    f.array_of(3)?;
    let member = Member {
        verifying_key: VerifyingKey::decode(f.bytes()?)?,
        kem_public: KemPublicKey::decode(f.bytes()?)?,
        slots: decode_list(f, decode_slot)?,
    };
    if member.slots.is_empty() {
        return Err(FormatError::Malformed);
    }
    Ok(member)
}

/// `[type, sealed root, type-specific fields...]`
fn encode_slot<'a>(w: &'a mut Writer, slot: &Slot) -> &'a mut Writer {
    let (kind, root) = match slot {
        Slot::Password { root, .. } => (1u8, root),
        Slot::Recovery { root, .. } => (2, root),
        Slot::Keyfile { root, .. } => (3, root),
        Slot::Recipient { root } => (4, root),
    };
    w.array(slot_fields(kind))
        .uint(kind)
        .bytes(&root.kem_ct)
        .bytes(&root.wrapped);
    match slot {
        Slot::Password {
            params, wrapped, ..
        } => w
            .bytes(wrapped)
            .uint(params.m_kib)
            .uint(params.t)
            .uint(params.p)
            .bytes(&params.salt),
        Slot::Recovery { wrapped, .. } | Slot::Keyfile { wrapped, .. } => w.bytes(wrapped),
        Slot::Recipient { .. } => w,
    }
}

fn slot_fields(kind: u8) -> usize {
    match kind {
        1 => 8,
        2 | 3 => 4,
        _ => 3,
    }
}

fn decode_slot(f: &mut Reader) -> Result<Slot, FormatError> {
    let fields = f.array()?;
    let kind: u8 = f.uint()?;
    if fields != slot_fields(kind) {
        return Err(FormatError::Malformed);
    }
    let root = SealedRoot {
        kem_ct: f.bytes()?.to_vec(),
        wrapped: f.bytes()?.to_vec(),
    };
    let slot = match kind {
        1 => {
            let wrapped = f.bytes()?.to_vec();
            let params = Argon2Params {
                m_kib: f.uint()?,
                t: f.uint()?,
                p: f.uint()?,
                salt: *f.fixed()?,
            };
            params.validate()?;
            Slot::Password {
                params,
                wrapped,
                root,
            }
        }
        2 => Slot::Recovery {
            wrapped: f.bytes()?.to_vec(),
            root,
        },
        3 => Slot::Keyfile {
            wrapped: f.bytes()?.to_vec(),
            root,
        },
        4 => Slot::Recipient { root },
        _ => return Err(FormatError::Malformed),
    };
    if !slot.has_valid_shape() {
        return Err(FormatError::Malformed);
    }
    Ok(slot)
}

fn decode_prev_root(f: &mut Reader) -> Result<Vec<u8>, FormatError> {
    let root = f.fixed::<{ sealed_len(32) }>()?;
    Ok(root.to_vec())
}

/// Nothing is reserved in advance, so the list costs what `read` accepts. A slot
/// or a root takes about as much memory as its bytes. A member takes about ten
/// times as much, because its keys are kept unpacked: a configuration full of
/// valid members still costs that much.
fn decode_list<'a, T>(
    f: &mut Reader<'a>,
    read: impl Fn(&mut Reader<'a>) -> Result<T, FormatError>,
) -> Result<Vec<T>, FormatError> {
    let mut out = Vec::new();
    for _ in 0..f.array()? {
        out.push(read(f)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        entry::EntryKind,
        header::{FileHeader, merkle_root, sign_with},
        slots::{Argon2Params, open_recipient_slot, seal_password_slot},
    };

    fn payload(root: &Secret<32>) -> SlotPayload {
        SlotPayload {
            root: Secret::from_bytes(*root.expose()),
            identity: Identity::generate(),
        }
    }

    fn recipient(identity: &Identity, root: &Secret<32>) -> Member {
        let (vk, kem) = (identity.signing.verifying_key(), identity.kem.public_key());
        Member::recipient(vk, kem, root)
    }

    fn vault() -> (SlotPayload, Config) {
        let owner = payload(&Secret::random());
        let cfg = create_vault(false, recipient(&owner.identity, &owner.root), &owner);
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
            kind: EntryKind::File,
            root: change_of_epoch(epoch),
            file_id: [1; 16],
            parent_dir_id: [2; 16],
            enc_name_hash: [3; 32],
            version: 1,
            plain_len: 0,
            meta_enc: vec![],
            wrapped_file_key: vec![],
            merkle_root: merkle_root(&[]),
            signer: id(p),
        };
        let sig = sign_with(&h, &cfg.vault_id, &p.identity.signing);
        (h, sig)
    }

    /// Asks the interface, as entries do. The root is not needed for that.
    fn verify_file(cfg: &Config, h: &FileHeader, sig: &[u8]) -> Result<(), FormatError> {
        let root = |epoch| RootKeys::of(&Secret::random(), &cfg.vault_id, change_of_epoch(epoch));
        let roots = (0..=cfg.epoch).map(root).collect();
        let access = EpochAccess::of(cfg, Secret::random(), roots);
        let checked = crate::access::verify_file(&access, h, sig);
        let checked = checked.and_then(|()| crate::access::root_of(&access, h).map(drop));
        checked.map_err(FormatError::in_present_words)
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
    fn access_tells_former_members_and_unknown_roots_apart() {
        let (owner, other, cfg) = shared();
        let (next, root) = rotate(&cfg, &owner, &[id(&other)]).unwrap();
        let wrong = EpochAccess::new(&next, &owner.root);
        assert_eq!(wrong.err(), Some(FormatError::AuthFailed));
        let mut access = EpochAccess::new(&next, &root).unwrap();
        assert_eq!(access.current_root().change, change_of_epoch(1));
        assert!(access.root(&change_of_epoch(0)).is_some());
        assert!(access.root(&change_of_epoch(2)).is_none());

        let check = |access: &EpochAccess, by: &SlotPayload| {
            let (h, sig) = signed_header(&next, by, 0);
            crate::access::verify_file(access, &h, &sig)
        };
        assert_eq!(check(&access, &owner), Ok(()));
        assert_eq!(check(&access, &other), Err(FormatError::UnknownSigner));
        let members = cfg.members.iter();
        access.set_former(members.map(|m| (m.id(), m.verifying_key.clone())).collect());
        assert_eq!(check(&access, &owner), Ok(()));
        assert_eq!(check(&access, &other), Err(FormatError::DoesNotCount));
        // A name is a number of 32 bytes: nothing of it is cut off.
        let mut large = change_of_epoch(1);
        large[0] = 1;
        assert!(access.root(&large).is_none());
    }

    #[test]
    fn configuration_changed_after_it_was_made_gives_no_access() {
        let (owner, other, mut cfg) = shared();
        assert!(EpochAccess::new(&cfg, &owner.root).is_ok());
        cfg.members.retain(|m| m.id() != id(&other));
        let result = EpochAccess::new(&cfg, &owner.root);
        assert_eq!(result.err(), Some(FormatError::AuthFailed));
    }

    #[test]
    fn unknown_suite_rejected() {
        let (_, cfg) = vault();
        let good = cfg.encode();
        // After the start of the array, the version and the id of 16 bytes.
        let at = 1 + 1 + 17;
        assert_eq!(good[at], 2);
        for suite in [1, 3] {
            let mut bytes = good.clone();
            bytes[at] = suite;
            assert_eq!(
                Config::decode(&bytes).err(),
                Some(FormatError::UnknownSuite(suite.into()))
            );
        }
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
        let mut slot = seal_password_slot("pw", None, params, &owner).unwrap();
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
        let owner1 = open_recipient_slot(&owner.identity, &c1.members[0].slots[0]).unwrap();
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
        base.members[0].slots = vec![seal_password_slot("pw", None, params, &owner).unwrap()];
        let (next, root) = rotate(&base, &other, &[]).unwrap();
        let opened =
            crate::slots::open_password_slot("pw", None, &next.members[0].slots[0]).unwrap();
        assert_eq!(opened.root.expose(), root.expose());
    }

    #[test]
    fn revoked_member_cannot_open_new_epoch() {
        let (owner, other, cfg) = shared();
        let (next, _) = rotate(&cfg, &owner, &[id(&other)]).unwrap();
        assert_eq!(verify_successor(&cfg, &next), Ok(()));
        assert_eq!(next.members.len(), 1);
        assert_eq!(
            open_recipient_slot(&other.identity, &next.members[0].slots[0]).err(),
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
        assert!(h.root < change_of_epoch(next.epoch));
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
    fn file_of_a_later_epoch_is_rejected() {
        let (owner, cfg) = vault();
        let (h, sig) = signed_header(&cfg, &owner, 1);
        assert_eq!(verify_file(&cfg, &h, &sig), Err(FormatError::EpochRollback));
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
        cfg.members[1].slots.push(seal_recovery_slot(&key, &other));
        let cfg = cfg.seal(&owner.identity, &owner.root);

        let (kept, root) = rotate(&cfg, &owner, &[]).unwrap();
        let slots = &kept.members[1].slots;
        let by_key = open_recovery_slot(&key, &slots[1]).unwrap();
        assert_eq!(by_key.root.expose(), root.expose());
        let by_identity = open_recipient_slot(&other.identity, &slots[0]).unwrap();
        assert_eq!(by_identity.root.expose(), root.expose());

        let (revoked, _) = rotate(&cfg, &owner, &[id(&other)]).unwrap();
        for slot in revoked.members.iter().flat_map(|m| &m.slots) {
            assert!(open_recovery_slot(&key, slot).is_err());
            assert!(open_recipient_slot(&other.identity, slot).is_err());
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
        let slot = seal_recovery_slot(&key, &mallory);
        assert!(open_recovery_slot(&key, &slot).is_ok());
        planted.members[0].slots.push(slot);
        let planted = seal_successor(&cfg, planted, &mallory);
        assert_eq!(verify_successor(&cfg, &planted), Ok(()));

        let (next, _) = rotate(&planted, &owner, &[id(&mallory)]).unwrap();
        assert_eq!(next.members[0].slots.len(), 2);
        for slot in &next.members[0].slots {
            assert!(open_recovery_slot(&key, slot).is_err());
            assert!(open_recipient_slot(&mallory.identity, slot).is_err());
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
        let fake = Member::recipient(vk, kem, &mallory.root);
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
        let sig = sign_with(&h, &cfg.vault_id, &other.identity.signing);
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
        let good = seal_recovery_slot(&Secret::random(), &owner);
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
        let password =
            |text: &str, me: &SlotPayload| seal_password_slot(text, None, params(), me).unwrap();
        let (owner, other, cfg) = shared();
        let recovery = Secret::random();
        let kept = seal_recovery_slot(&recovery, &owner);
        let old = replace_slots(&cfg, &owner, vec![password("old", &owner), kept.clone()]).unwrap();
        let new = replace_slots(&old, &owner, vec![password("new", &owner), kept]).unwrap();
        assert_eq!(verify_successor(&cfg, &old), Ok(()));
        assert_eq!(verify_successor(&old, &new), Ok(()));

        let slots = &new.member(&id(&owner)).unwrap().slots;
        assert!(open_password_slot("old", None, &slots[0]).is_err());
        assert!(open_password_slot("new", None, &slots[0]).is_ok());
        assert!(open_recovery_slot(&recovery, &slots[1]).is_ok());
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
        let state = DeviceState::of(&cfg);
        let bytes = state.encode();
        assert_eq!(DeviceState::decode(&bytes), Ok(state));
        assert!(DeviceState::decode(b"").is_err());
        assert!(DeviceState::decode(&bytes[..bytes.len() - 1]).is_err());
    }
}
