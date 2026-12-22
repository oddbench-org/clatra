//! Requests to be invited.
//!
//! Somebody who is to become a member makes an identity on their own device
//! and leaves its public keys in the storage folder. Anybody who can write to
//! the folder can do the same, and the provider sees every request: its keys,
//! its name and its time. So a request proves nothing about who asks. A
//! member learns that by comparing the fingerprint over another channel, and
//! then approves exactly the keys that were compared.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
};

use clatra_core::{
    config::Config,
    fingerprint::FINGERPRINT_LEN,
    request::{MAX_REQUESTS_SHOWN, REQUEST_STEM_LEN, Request, open_request},
    slots::{Identity, Slot, SlotPayload},
    types::FormatError,
};
use clatra_storage::{Store, disk::Disk};
use data_encoding::HEXLOWER;

use crate::{
    Error, Storage,
    access::{configs, signer_fingerprint},
};

/// What a request is to this storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asks {
    /// Its keys are new here.
    Pending,
    /// Its keys belong to a member: somebody has approved it.
    Answered,
    /// Its keys belonged to a member whose access was taken away. Whoever
    /// can write to the folder can put such a request back, so it is not to
    /// be shown as a new one, and the fingerprint has to be compared again:
    /// see [`Storage::approve_with_care`].
    FormerMember,
    /// Its keys may have belonged to a member before: this device has not
    /// seen them, but not every version of the configuration is in the
    /// folder, so nobody can tell. To be treated as a former member.
    Unknown,
}

/// A request found in the storage.
#[derive(Clone, Debug, PartialEq)]
pub struct Asking {
    /// The name and the time in it are not verified.
    pub request: Request,
    pub asks: Asks,
}

/// See [`Storage::requests`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Requests {
    pub shown: Vec<Asking>,
    /// Files with the name of a request that were not looked at. Somebody
    /// can leave many requests to bury a real one: tell the person that
    /// there are more, and find the awaited one with
    /// [`Storage::request_with`].
    pub hidden: usize,
}

/// How many files [`Storage::requests`] reads at most. Somebody can leave
/// any number of files that only look like requests.
pub const MOST_READ: usize = 4 * MAX_REQUESTS_SHOWN;

/// The name of the file of a request without its extension.
fn stem_of(member_id: &[u8; 32]) -> String {
    HEXLOWER.encode(&member_id[..REQUEST_STEM_LEN / 2])
}

/// The id of the storage in a folder, read without any key. Nothing vouches
/// for it; a request for a wrong storage is simply never seen by a member.
///
/// Anybody who can write to the folder can put a configuration of another
/// storage there. Then only a human can say which one is meant: `expected`
/// is their answer.
fn storage_id<D: Disk>(store: &Store<D>, expected: Option<&[u8; 16]>) -> Result<[u8; 16], Error> {
    let found: BTreeSet<[u8; 16]> = configs(store)?.iter().map(|c| c.vault_id).collect();
    match (expected, found.len()) {
        (Some(id), _) if found.contains(id) => Ok(*id),
        (Some(_), _) => Err(Error::NoStorage),
        (None, 1) => Ok(found.into_iter().next().expect("there is one")),
        (None, _) => Err(Error::MixedStorages(found.into_iter().collect())),
    }
}

/// Leaves a request to be invited to the storage in `disk`, in place of an
/// earlier one of the same identity. For somebody who cannot open the
/// storage yet: keep the identity on the device until a member has approved,
/// and show its fingerprint to that member over another channel.
///
/// `Format(Malformed)` for a name that is empty or longer than
/// [`clatra_core::request::MAX_REQUEST_NAME_LEN`] bytes. `MixedStorages`
/// with their ids if the folder holds configurations of more than one
/// storage and `storage` does not say which is meant: show them and let the
/// person choose, by what the one who invites has told them.
pub fn leave_request<D: Disk>(
    disk: D,
    identity: &Identity,
    name: Option<&str>,
    created_ms: u64,
    storage: Option<&[u8; 16]>,
) -> Result<Request, Error> {
    let store = Store::new(disk);
    let id = storage_id(&store, storage)?;
    let request = Request::new(id, identity, created_ms, name)?;
    store.put_request(&request.stem(), &request.encode())?;
    Ok(request)
}

/// The request this identity has left in the storage, if it is still there
/// and still its own. `storage` as for [`leave_request`].
pub fn own_request<D: Disk>(
    disk: D,
    identity: &Identity,
    storage: Option<&[u8; 16]>,
) -> Result<Option<Request>, Error> {
    let store = Store::new(disk);
    let stem = stem_of(&identity.id());
    let bytes = match store.read_request(&stem) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::FileTooLarge) => {
            return Ok(None);
        }
        bytes => bytes?,
    };
    Ok(open_request(&bytes, &storage_id(&store, storage)?, &stem).ok())
}

/// Takes the request of this identity back. Nothing happens if there is none.
pub fn withdraw_request<D: Disk>(disk: D, identity: &Identity) -> Result<(), Error> {
    Ok(Store::new(disk).remove_request(&stem_of(&identity.id()))?)
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// The request in the file `stem`, if it is one for this storage.
    fn request(&self, stem: &str) -> Result<Option<Asking>, Error> {
        let bytes = match self.changes.store().read_request(stem) {
            // Gone meanwhile, or a planted giant.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::FileTooLarge) => {
                return Ok(None);
            }
            bytes => bytes?,
        };
        let request = open_request(&bytes, &self.config.vault_id, stem).ok();
        Ok(request.map(|request| Asking {
            asks: self.asks(&request.member_id()),
            request,
        }))
    }

    pub(crate) fn asks(&self, member_id: &[u8; 32]) -> Asks {
        let is_member = self.config.members.iter().any(|m| m.id() == *member_id);
        // By what the folder shows, and by what this device has seen: old
        // versions of the configuration can be taken out of the folder.
        let was_member = self.former.contains_key(member_id) || self.state.has_member(member_id);
        match (is_member, was_member) {
            (true, _) => Asks::Answered,
            (false, true) => Asks::FormerMember,
            (false, false) if !self.is_history_whole => Asks::Unknown,
            (false, false) => Asks::Pending,
        }
    }

    /// Who asks to be invited: the first [`MAX_REQUESTS_SHOWN`] requests by
    /// the names of their files. Files that are no requests are skipped,
    /// and `check` reports them; but no more than [`MOST_READ`] files are
    /// read, whatever they are.
    pub fn requests(&self) -> Result<Requests, Error> {
        let stems = self.changes.store().requests()?.items;
        let mut found = Requests::default();
        let mut stems = stems.iter();
        for stem in stems.by_ref().take(MOST_READ) {
            found.shown.extend(self.request(stem)?);
            if found.shown.len() == MAX_REQUESTS_SHOWN {
                break;
            }
        }
        found.hidden = stems.count();
        Ok(found)
    }

    /// The request with this fingerprint, wherever it is among the others:
    /// the one a person awaits, whose fingerprint they got over another
    /// channel. It reads every request, which takes a while if somebody has
    /// left very many.
    pub fn request_with(
        &self,
        fingerprint: &[u8; FINGERPRINT_LEN],
    ) -> Result<Option<Asking>, Error> {
        for stem in self.changes.store().requests()?.items {
            let asking = self.request(&stem)?;
            if let Some(asking) = asking.filter(|a| a.request.fingerprint() == *fingerprint) {
                return Ok(Some(asking));
            }
        }
        Ok(None)
    }

    /// Makes the one who asks a member, with access to everything, also to
    /// the past. `fingerprint` is the one that was compared over another
    /// channel, not one read from the request: the request is read again,
    /// and `Changed` if its keys are not those, since somebody can swap the
    /// file after it was shown.
    ///
    /// Nothing happens if these keys are a member already. `WasMember` if
    /// they were one before, or may have been, see [`Asks::Unknown`].
    pub fn approve(
        &mut self,
        member_id: &[u8; 32],
        fingerprint: &[u8; FINGERPRINT_LEN],
    ) -> Result<(), Error> {
        self.approve_as(member_id, fingerprint, false)
    }

    /// As [`Storage::approve`], also for keys whose access was taken away
    /// before, or of which nobody can tell. Call it only after the person
    /// has compared the fingerprint anew and knows that it may be a former
    /// member who comes back: the request itself can be an old one that
    /// somebody has put back.
    pub fn approve_with_care(
        &mut self,
        member_id: &[u8; 32],
        fingerprint: &[u8; FINGERPRINT_LEN],
    ) -> Result<(), Error> {
        self.approve_as(member_id, fingerprint, true)
    }

    fn approve_as(
        &mut self,
        member_id: &[u8; 32],
        fingerprint: &[u8; FINGERPRINT_LEN],
        is_former_meant: bool,
    ) -> Result<(), Error> {
        // With the newest list of members: another member may have answered.
        self.settle()?;
        let changed = || Error::Storage(clatra_storage::Error::Changed);
        let stem = stem_of(member_id);
        let asking = match self.request(&stem)? {
            Some(asking) => asking,
            // Something else is under its name now.
            None if self.changes.store().requests()?.items.contains(&stem) => {
                return Err(changed());
            }
            None => return Err(Error::NotFound),
        };
        let request = asking.request;
        // The name of the file is only half of the id.
        if request.member_id() != *member_id || request.fingerprint() != *fingerprint {
            return Err(changed());
        }
        match asking.asks {
            Asks::Answered => return Ok(()),
            Asks::FormerMember | Asks::Unknown if !is_former_meant => {
                return Err(Error::WasMember);
            }
            _ => {}
        }
        self.add_member(request.verifying_key, request.kem_public)
    }

    /// Deletes a request: one that is refused, or one that was answered and
    /// is not needed any more. Nothing happens if it is gone.
    pub fn discard_request(&mut self, member_id: &[u8; 32]) -> Result<(), Error> {
        let store = self.changes.store();
        Ok(store.remove_request(&stem_of(member_id))?)
    }

    /// The ways in which this person opens the storage now. To change one of
    /// them and keep the others, give these back from
    /// [`Storage::replace_slots`]: it replaces all of them.
    pub fn own_slots(&self) -> &[Slot] {
        let id = self.me.identity.id();
        let me = self.config.members.iter().find(|m| m.id() == id);
        me.map_or(&[], |me| &me.slots)
    }

    /// The keys of this person, which open the storage without a password.
    /// Only to keep them where the platform keeps secrets, if the person
    /// asks for that.
    pub fn own_identity(&self) -> Identity {
        Identity::from_seed(&self.me.identity.seed())
    }

    /// The member id of this person.
    pub fn own_id(&self) -> [u8; 32] {
        self.me.identity.id()
    }

    /// Whether this person was approved and has not finished joining: the
    /// storage opens only with the identity that is kept on this device.
    pub fn is_joining(&self) -> bool {
        let is_recipient = |slot: &Slot| matches!(slot, Slot::Recipient { .. });
        self.own_slots().iter().any(is_recipient)
    }

    /// The fingerprint of the member who signed the version of the
    /// configuration in which these keys became a member, this time: the
    /// first of the versions without a break up to the current one that
    /// name them. Each version names the hash of the one before, so nobody
    /// can change that afterwards.
    ///
    /// `None` if they are no member, or if a version is missing from the
    /// folder before it can be told.
    pub fn who_added(&self, member_id: &[u8; 32]) -> Result<Option<[u8; FINGERPRINT_LEN]>, Error> {
        let has = |config: &Config| config.members.iter().any(|m| m.id() == *member_id);
        if !has(&self.config) {
            return Ok(None);
        }
        let available = configs(self.changes.store())?;
        let by_hash: BTreeMap<_, _> = available.iter().map(|c| (c.hash(), c)).collect();
        let mut first = &self.config;
        // Without a version before, it is whoever made the storage.
        while let Some(before) = first.prev_hash {
            match by_hash.get(&before) {
                Some(before) if has(before) => first = before,
                Some(_) => break,
                None => return Ok(None),
            }
        }
        signer_fingerprint(first).map(Some)
    }

    /// The last step of joining, after the first opening with the identity.
    /// `signer` is the fingerprint of the one who invited, as the person has
    /// it from them over another channel: `SignerNotCompared` unless it is
    /// that of the member who added these keys, see [`Storage::who_added`],
    /// or if the folder does not show who that was. Otherwise the person
    /// would put a password on a storage that anybody could have made for
    /// their public keys. An earlier membership of the same person does not
    /// count: whoever added them then may be gone, or may be the reason
    /// they are back with new keys.
    ///
    /// `slots` returns the person's own ways to open the storage, a password
    /// and perhaps a recovery key, which take the place of the one made by
    /// the member who approved. Then the request is deleted.
    ///
    /// It can be repeated after an interruption, with the identity: `false`
    /// if the slots had been replaced before, and `slots` was not called.
    /// Keep the identity on the device until this has succeeded.
    pub fn finish_joining(
        &mut self,
        signer: &[u8; FINGERPRINT_LEN],
        slots: impl FnOnce(&SlotPayload) -> Result<Vec<Slot>, FormatError>,
    ) -> Result<bool, Error> {
        let is_first = self.is_joining();
        if is_first {
            if self.who_added(&self.own_id())? != Some(*signer) {
                return Err(Error::SignerNotCompared);
            }
            self.replace_slots(|me| {
                let slots = slots(me)?;
                // Otherwise it would never be over.
                match slots.iter().any(|s| matches!(s, Slot::Recipient { .. })) {
                    true => Err(FormatError::InvalidSuccessor),
                    false => Ok(slots),
                }
            })?;
        }
        let id = self.me.identity.id();
        self.discard_request(&id)?;
        Ok(is_first)
    }
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        Secret, Suite,
        fingerprint::fingerprint_bytes,
        slots::{Argon2Params, seal_password_slot, seal_recovery_slot},
    };
    use clatra_storage::{
        layout,
        testing::{Fault, TestDisk},
    };

    use super::*;
    use crate::{
        Fix, Key, Kind,
        testing::{Person, Test, World, put_config},
    };

    fn fingerprint(identity: &Identity) -> [u8; FINGERPRINT_LEN] {
        fingerprint_bytes(
            &identity.kem.public_key(),
            &identity.signing.verifying_key(),
        )
    }

    fn is_changed<T>(result: Result<T, Error>) -> bool {
        matches!(result, Err(Error::Storage(clatra_storage::Error::Changed)))
    }

    fn password(password: &str) -> Key<'_> {
        Key::Password {
            password,
            keyfile: None,
            max_memory_kib: Argon2Params::MIN_M_KIB,
            max_attempts: crate::USUAL_ATTEMPTS,
        }
    }

    fn password_slot(password: &str, me: &SlotPayload) -> Result<Slot, FormatError> {
        let params = Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [1; 16],
        };
        seal_password_slot(Suite::Aes256Gcm, password, None, params, me)
    }

    fn recovery_slot(key: &Secret<32>, me: &SlotPayload) -> Slot {
        seal_recovery_slot(Suite::Aes256Gcm, key, me)
    }

    /// The first opening of somebody who was approved.
    fn accept<'a>(world: &'a World, person: &'a Person) -> Test<'a> {
        let key = Key::Identity(&person.identity);
        let mut offers = Storage::<_, &TestDisk>::offers(&world.disk, &key, None).unwrap();
        Storage::accept_offer(&world.disk, &person.local, offers.remove(0)).unwrap()
    }

    fn states(found: &Requests) -> Vec<Asks> {
        found.shown.iter().map(|asking| asking.asks).collect()
    }

    #[test]
    fn request_is_left_approved_and_finished() {
        let (world, bob) = (World::new(), Person::new());
        let none = leave_request(&world.disk, &bob.identity, None, 5, None);
        assert!(matches!(none, Err(Error::NoStorage)));
        let mut a = world.create();
        assert_eq!(a.requests().unwrap(), Requests::default());
        let long = "a".repeat(65);
        let refused = leave_request(&world.disk, &bob.identity, Some(&long), 5, None);
        assert!(matches!(
            refused,
            Err(Error::Format(FormatError::Malformed))
        ));
        assert_eq!(own_request(&world.disk, &bob.identity, None).unwrap(), None);

        leave_request(&world.disk, &bob.identity, Some("Bob"), 5, None).unwrap();
        // Asking again takes the place of the first request.
        let left = leave_request(&world.disk, &bob.identity, Some("Bob"), 6, None).unwrap();
        assert_eq!(left.vault_id, world.id());
        assert_eq!(
            own_request(&world.disk, &bob.identity, None).unwrap(),
            Some(left.clone())
        );
        // It gives no access yet.
        let key = Key::Identity(&bob.identity);
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &key, None);
        assert!(matches!(offers.err(), Some(Error::WrongKey)));

        let found = a.requests().unwrap();
        assert_eq!((states(&found), found.hidden), (vec![Asks::Pending], 0));
        let shown = &found.shown[0].request;
        assert_eq!((shown.name.as_deref(), shown.created_ms), (Some("Bob"), 6));
        let print = fingerprint(&bob.identity);
        assert_eq!(shown.fingerprint(), print);
        assert_eq!(
            a.request_with(&print).unwrap(),
            Some(found.shown[0].clone())
        );
        assert_eq!(a.request_with(&[0; 20]).unwrap(), None);

        // Only the keys that were compared are added.
        assert!(is_changed(a.approve(&bob.id(), &[0; 20])));
        let unknown = a.approve(&world.identity().id(), &print);
        assert!(matches!(unknown, Err(Error::NotFound)));
        assert_eq!(a.config().members.len(), 1);
        a.approve(&bob.id(), &print).unwrap();
        assert_eq!((a.config().members.len(), a.config().seq), (2, 1));
        assert_eq!(states(&a.requests().unwrap()), [Asks::Answered]);
        // Once is enough.
        a.approve(&bob.id(), &print).unwrap();
        assert_eq!(a.config().seq, 1);

        drop(accept(&world, &bob));
        // What was compared at the first opening is kept on the device.
        let key = Key::Identity(&bob.identity);
        let mut b = Storage::open(&world.disk, &bob.local, &world.id(), &key).unwrap();
        assert!(b.is_joining());
        let inviter = fingerprint(&world.identity());
        let recovery = Secret::random();
        let own = |me: &SlotPayload| {
            Ok(vec![
                password_slot("own", me)?,
                recovery_slot(&recovery, me),
            ])
        };
        // The slot of the one who approved is not a way to stay.
        let kept = b.own_slots().to_vec();
        let refused = b.finish_joining(&inviter, |_| Ok(kept));
        assert!(matches!(
            refused,
            Err(Error::Format(FormatError::InvalidSuccessor))
        ));
        assert!(
            own_request(&world.disk, &bob.identity, None)
                .unwrap()
                .is_some()
        );
        // Not without the fingerprint of the one who invited: not one's
        // own, and not that of somebody else.
        for wrong in [print, [3; 20]] {
            let refused = b.finish_joining(&wrong, |_| panic!("not compared"));
            assert!(matches!(refused, Err(Error::SignerNotCompared)));
        }
        assert!(b.is_joining());
        assert!(b.finish_joining(&inviter, own).unwrap());
        assert!(!b.is_joining());
        let kinds = b.own_slots().iter().map(|slot| match slot {
            Slot::Password { .. } => "password",
            Slot::Recovery { .. } => "recovery",
            _ => "other",
        });
        assert_eq!(kinds.collect::<Vec<_>>(), ["password", "recovery"]);
        assert_eq!(own_request(&world.disk, &bob.identity, None).unwrap(), None);
        // Again does nothing, and asks for no slots.
        assert!(
            !b.finish_joining(&inviter, |_| panic!("it is over"))
                .unwrap()
        );
        drop(b);
        let id = world.id();
        for key in [password("own"), Key::Recovery(&recovery)] {
            Storage::open(&world.disk, &bob.local, &id, &key).unwrap();
        }
        a.refresh().unwrap();
        assert_eq!(a.requests().unwrap(), Requests::default());
    }

    #[test]
    fn request_is_withdrawn_or_discarded() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        withdraw_request(&world.disk, &bob.identity).unwrap();
        leave_request(&world.disk, &bob.identity, None, 1, None).unwrap();
        leave_request(&world.disk, &carol.identity, None, 1, None).unwrap();
        assert_eq!(a.requests().unwrap().shown.len(), 2);
        withdraw_request(&world.disk, &bob.identity).unwrap();
        a.discard_request(&carol.id()).unwrap();
        a.discard_request(&carol.id()).unwrap();
        assert_eq!(a.requests().unwrap(), Requests::default());
        assert_eq!(a.config().members.len(), 1);
    }

    #[test]
    fn request_is_for_one_storage() {
        let (world, other, bob) = (World::new(), World::new(), Person::new());
        let (a, o) = (world.create(), other.create());
        let left = leave_request(&other.disk, &bob.identity, None, 1, None).unwrap();
        // Copied into another storage it is no request there.
        let store = a.changes.store();
        store.put_request(&left.stem(), &left.encode()).unwrap();
        assert_eq!(a.requests().unwrap(), Requests::default());
        assert_eq!(own_request(&world.disk, &bob.identity, None).unwrap(), None);
        // Where two storages are mixed, nobody knows which one is asked.
        put_config(&world, o.config());
        let refused = leave_request(&world.disk, &bob.identity, None, 1, None);
        let Err(Error::MixedStorages(mut ids)) = refused else {
            panic!("two storages are here");
        };
        ids.sort();
        let mut expected = [world.id(), other.id()];
        expected.sort();
        assert_eq!(ids, expected);
        // The person says which one is meant.
        let id = world.id();
        let left = leave_request(&world.disk, &bob.identity, None, 1, Some(&id)).unwrap();
        assert_eq!(left.vault_id, id);
        let own = own_request(&world.disk, &bob.identity, Some(&id)).unwrap();
        assert_eq!(own, Some(left));
        assert!(matches!(
            own_request(&world.disk, &bob.identity, None),
            Err(Error::MixedStorages(_))
        ));
        let absent = leave_request(&world.disk, &bob.identity, None, 1, Some(&[9; 16]));
        assert!(matches!(absent, Err(Error::NoStorage)));
    }

    #[test]
    fn replayed_request_of_a_revoked_member_does_not_look_new() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let left = leave_request(&world.disk, &bob.identity, Some("Bob"), 5, None).unwrap();
        let print = fingerprint(&bob.identity);
        a.approve(&bob.id(), &print).unwrap();
        let mut b = accept(&world, &bob);
        let recovery = Secret::random();
        let inviter = fingerprint(&world.identity());
        b.finish_joining(&inviter, |me| Ok(vec![recovery_slot(&recovery, me)]))
            .unwrap();
        drop(b);
        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(a.requests().unwrap(), Requests::default());

        // Whoever can write to the folder puts the old file back.
        let store = a.changes.store();
        store.put_request(&left.stem(), &left.encode()).unwrap();
        let found = a.requests().unwrap();
        assert_eq!(states(&found), [Asks::FormerMember]);
        assert_eq!(
            a.request_with(&print).unwrap().unwrap().asks,
            Asks::FormerMember
        );
        let report = a.check(false).unwrap();
        assert_eq!(report.findings.len(), 1, "{report:?}");
        let finding = &report.findings[0];
        assert_eq!(
            (finding.kind, finding.fix()),
            (Kind::PendingRequest, Fix::None)
        );
        assert!(finding.detail.contains("a former member asks again"));

        assert!(matches!(
            a.approve(&bob.id(), &print),
            Err(Error::WasMember)
        ));
        assert_eq!(a.config().members.len(), 1);
        // Another device of the same person knows it as well.
        drop(a);
        let mut a = world.open();
        assert!(matches!(
            a.approve(&bob.id(), &print),
            Err(Error::WasMember)
        ));
        // Only somebody who means the former member lets them back.
        assert!(is_changed(a.approve_with_care(&bob.id(), &[1; 20])));
        a.approve_with_care(&bob.id(), &print).unwrap();
        assert_eq!(a.config().members.len(), 2);
        assert_eq!(states(&a.requests().unwrap()), [Asks::Answered]);
    }

    #[test]
    fn real_request_is_found_behind_many_others() {
        let world = World::new();
        let mut a = world.create();
        let people: Vec<Person> = (0..70).map(|_| Person::new()).collect();
        for person in &people {
            leave_request(&world.disk, &person.identity, None, 1, None).unwrap();
        }
        // The one that is awaited comes last by its name.
        let real = people.iter().max_by_key(|person| person.id()).unwrap();
        // Files that are no requests take no place among those shown.
        let junk = layout::request_path(&"00".repeat(16));
        world.disk.create(&junk, b"junk").unwrap();

        let found = a.requests().unwrap();
        assert_eq!((found.shown.len(), found.hidden), (MAX_REQUESTS_SHOWN, 6));
        assert!(states(&found).iter().all(|asks| *asks == Asks::Pending));
        let print = fingerprint(&real.identity);
        assert!(found.shown.iter().all(|a| a.request.fingerprint() != print));
        let stems: Vec<_> = found.shown.iter().map(|a| a.request.stem()).collect();
        assert!(stems.is_sorted());

        let asking = a.request_with(&print).unwrap().unwrap();
        assert_eq!(asking.asks, Asks::Pending);
        assert_eq!(asking.request.member_id(), real.id());
        a.approve(&real.id(), &print).unwrap();
        assert_eq!(a.config().members.len(), 2);
        accept(&world, real);
    }

    #[test]
    fn approve_refuses_a_request_that_was_swapped() {
        let (world, bob, eve) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let left = leave_request(&world.disk, &bob.identity, Some("Bob"), 5, None).unwrap();
        let print = fingerprint(&bob.identity);
        let shown = a.request_with(&print).unwrap().unwrap();
        assert_eq!(shown.request, left);

        // After it was shown, another one is put under its name.
        let theirs = Request::new(world.id(), &eve.identity, 5, Some("Bob")).unwrap();
        let store = a.changes.store();
        store.put_request(&left.stem(), &theirs.encode()).unwrap();
        assert!(is_changed(a.approve(&bob.id(), &print)));
        // Its own keys do not come in through the id of another either.
        let store = a.changes.store();
        store.put_request(&theirs.stem(), &theirs.encode()).unwrap();
        assert!(is_changed(
            a.approve(&bob.id(), &fingerprint(&eve.identity))
        ));
        assert!(is_changed(a.approve(&eve.id(), &print)));
        assert_eq!(a.config().members.len(), 1);

        // The same keys under another name and time are the same person.
        let again = leave_request(&world.disk, &bob.identity, Some("Robert"), 9, None).unwrap();
        assert_eq!(again.stem(), left.stem());
        a.approve(&bob.id(), &print).unwrap();
        let ids: Vec<_> = a.config().members.iter().map(|m| m.id()).collect();
        assert!(ids.contains(&bob.id()) && !ids.contains(&eve.id()));
    }

    #[test]
    fn joining_can_be_finished_after_a_crash_at_any_step() {
        let recovery = Secret::from_bytes([9; 32]);
        for count in 0..200 {
            let inviter_of = |world: &World| fingerprint(&world.identity());
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create();
            leave_request(&world.disk, &bob.identity, None, 1, None).unwrap();
            a.approve(&bob.id(), &fingerprint(&bob.identity)).unwrap();
            drop(a);
            let mut b = accept(&world, &bob);
            let inviter = inviter_of(&world);
            world.disk.settle();
            bob.local.settle();
            let disk = match count % 2 {
                0 => &world.disk,
                _ => &bob.local,
            };
            disk.fail_after(count / 2, Fault::PowerLoss);
            let result = b.finish_joining(&inviter, |me| Ok(vec![recovery_slot(&recovery, me)]));
            drop(b);
            world.disk.restart(count as u64);
            bob.local.restart(count as u64);

            // The identity is still on the device, and opens it.
            let id = world.id();
            let key = Key::Identity(&bob.identity);
            let mut b = Storage::open(&world.disk, &bob.local, &id, &key).unwrap();
            if result.is_ok() {
                assert!(!b.is_joining(), "step {count}");
            }
            b.finish_joining(&inviter, |me| Ok(vec![recovery_slot(&recovery, me)]))
                .unwrap();
            assert!(!b.is_joining() && b.own_slots().len() == 1, "step {count}");
            assert_eq!(own_request(&world.disk, &bob.identity, None).unwrap(), None);
            assert!(
                !b.finish_joining(&inviter, |_| panic!("it is over"))
                    .unwrap()
            );
            drop(b);
            let key = Key::Recovery(&recovery);
            Storage::open(&world.disk, &bob.local, &id, &key).unwrap();
            if count > 40 && result.is_ok() {
                return;
            }
        }
        panic!("never succeeds");
    }

    #[test]
    fn recovery_slot_stays_only_if_it_is_given_back() {
        let world = World::new();
        let mut s = world.create();
        let recovery = Secret::random();
        s.replace_slots(|me| {
            Ok(vec![
                password_slot("one", me)?,
                recovery_slot(&recovery, me),
            ])
        })
        .unwrap();
        // A new password beside the slots that are to stay.
        let kept: Vec<Slot> = s.own_slots().to_vec();
        let kept: Vec<Slot> = kept
            .into_iter()
            .filter(|s| matches!(s, Slot::Recovery { .. }))
            .collect();
        assert_eq!(kept.len(), 1);
        s.replace_slots(|me| Ok([vec![password_slot("two", me)?], kept].concat()))
            .unwrap();
        assert_eq!(s.own_slots().len(), 2);
        drop(s);
        let id = world.id();
        let open = |key| Storage::open(&world.disk, &world.local, &id, &key);
        assert!(matches!(open(password("one")).err(), Some(Error::WrongKey)));
        open(Key::Recovery(&recovery)).unwrap();
        let mut s = open(password("two")).unwrap();

        // Replacing means all of them: what is not given back is gone.
        s.replace_slots(|me| Ok(vec![password_slot("three", me)?]))
            .unwrap();
        assert_eq!(s.own_slots().len(), 1);
        drop(s);
        let open = |key| Storage::open(&world.disk, &world.local, &id, &key);
        assert!(matches!(
            open(Key::Recovery(&recovery)).err(),
            Some(Error::WrongKey)
        ));
        open(password("three")).unwrap();
    }

    #[test]
    fn check_tells_requests_from_what_only_has_their_name() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let pending = leave_request(&world.disk, &carol.identity, Some("Carol"), 1, None).unwrap();
        let answered = leave_request(&world.disk, &bob.identity, None, 1, None).unwrap();
        a.approve(&bob.id(), &fingerprint(&bob.identity)).unwrap();
        let junk = layout::request_path(&"0a".repeat(16));
        let long = layout::request_path(&"0b".repeat(16));
        // A real request, but of another storage.
        let dave = Person::new();
        let strange = Request::new([9; 16], &dave.identity, 1, None).unwrap();
        let store = a.changes.store();
        store
            .put_request(&strange.stem(), &strange.encode())
            .unwrap();
        let strange = layout::request_path(&strange.stem());
        let note = "request/notes.txt";
        world.disk.create(&junk, b"junk").unwrap();
        world.disk.create(&long, &[0; 8193]).unwrap();
        world.disk.create(note, b"x").unwrap();

        let report = a.check(false).unwrap();
        assert!(report.is_complete);
        let found = |path: &str| {
            let finding = report.findings.iter().find(|f| f.disk_path == path);
            let finding = finding.unwrap_or_else(|| panic!("{path}: {report:?}"));
            (finding.kind, finding.fix())
        };
        assert_eq!(report.findings.len(), 6, "{report:?}");
        let path = |r: &Request| layout::request_path(&r.stem());
        // It waits for a member: nothing is wrong, and nothing is repaired.
        assert_eq!(found(&path(&pending)), (Kind::PendingRequest, Fix::None));
        assert!(Kind::PendingRequest.is_note() && !Kind::AnsweredRequest.is_note());
        assert_eq!(
            found(&path(&answered)),
            (Kind::AnsweredRequest, Fix::Consent)
        );
        // Deleted only when a human has agreed.
        for path in [&strange, &long] {
            assert_eq!(found(path), (Kind::Foreign, Fix::Consent), "{path}");
        }
        // It may be a request that has only half arrived, or a copy of one.
        for path in [&junk, note] {
            assert_eq!(found(path), (Kind::Foreign, Fix::None), "{path}");
        }
        let pending_finding = report
            .findings
            .iter()
            .find(|f| f.kind == Kind::PendingRequest);
        assert!(a.repair(pending_finding.unwrap()).is_err());

        // What has changed since is not what was agreed to.
        let store = a.changes.store();
        store
            .put_request(&"0a".repeat(16), &pending.encode())
            .unwrap();
        let later = leave_request(&world.disk, &bob.identity, Some("Bob"), 2, None).unwrap();
        for finding in &report.findings {
            let result = a.repair(finding);
            let is_same = [&long, &strange].contains(&&finding.disk_path);
            assert_eq!(result.is_ok(), is_same, "{finding:?}");
        }
        assert_eq!(
            own_request(&world.disk, &bob.identity, None).unwrap(),
            Some(later)
        );

        world.disk.remove_file(note).unwrap();
        let report = a.check(false).unwrap();
        let kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
        let expected = [Kind::Foreign, Kind::PendingRequest, Kind::AnsweredRequest];
        assert_eq!(kinds.len(), 3, "{report:?}");
        assert!(expected.iter().all(|kind| kinds.contains(kind)));
        for finding in report.findings.iter().filter(|f| f.fix() == Fix::Consent) {
            a.repair(finding).unwrap();
        }
        let report = a.check(false).unwrap();
        let kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
        assert_eq!(kinds, [Kind::PendingRequest]);
        assert_eq!(states(&a.requests().unwrap()), [Asks::Pending]);
    }

    #[test]
    fn request_in_another_case_gets_its_name_back() {
        let (world, bob) = (World::ignoring_case(), Person::new());
        let mut a = world.create();
        let left = leave_request(&world.disk, &bob.identity, None, 1, None).unwrap();
        let right = layout::request_path(&left.stem());
        let upper = format!("request/{}.CLQ", left.stem().to_uppercase());
        world.disk.rename(&right, &upper).unwrap();
        // Junk under such a name is not proven to be a request.
        let junk = format!("request/{}.CLQ", "0A".repeat(16));
        world.disk.create(&junk, b"junk").unwrap();
        assert_eq!(a.requests().unwrap(), Requests::default());

        let report = a.check(false).unwrap();
        let fixes: Vec<_> = report
            .findings
            .iter()
            .map(|f| (&*f.disk_path, f.kind, f.fix()))
            .collect();
        // In the order of their names, and the stem of a request is random.
        let mut expected = [
            (&*junk, Kind::WrongCase, Fix::None),
            (&*upper, Kind::WrongCase, Fix::Safe),
        ];
        expected.sort_by_key(|(path, ..)| *path);
        assert_eq!(fixes, expected);
        for finding in &report.findings {
            let _ = a.repair(finding);
        }
        assert_eq!(states(&a.requests().unwrap()), [Asks::Pending]);
        assert!(world.disk.read(&junk, 10).is_ok());
    }

    #[test]
    fn former_member_is_known_when_history_is_withheld() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        leave_request(&world.disk, &bob.identity, Some("Bob"), 5, None).unwrap();
        let print = fingerprint(&bob.identity);
        a.approve(&bob.id(), &print).unwrap();
        let with_bob = layout::ConfigName::new(a.config().seq, &a.config().hash());
        a.revoke(&[bob.id()]).unwrap();
        // Two more changes, so that the device is well past it.
        a.replace_slots(|me| Ok(vec![recovery_slot(&Secret::random(), me)]))
            .unwrap();
        assert_eq!(a.asks(&bob.id()), Asks::FormerMember);
        drop(a);
        // The provider withholds the version in which Bob was a member, and
        // puts his old request back.
        world.disk.remove_file(&with_bob.path()).unwrap();
        leave_request(&world.disk, &bob.identity, Some("Robert"), 9, None).unwrap();
        let mut a = world.open();
        // This device has seen him.
        assert_eq!(a.asks(&bob.id()), Asks::FormerMember);
        assert!(matches!(
            a.approve(&bob.id(), &print),
            Err(Error::WasMember)
        ));

        // Of somebody it has not seen it cannot tell, with a gap in the
        // history, and says so.
        leave_request(&world.disk, &carol.identity, None, 9, None).unwrap();
        let carols = fingerprint(&carol.identity);
        assert_eq!(
            a.request_with(&carols).unwrap().unwrap().asks,
            Asks::Unknown
        );
        let report = a.check(false).unwrap();
        let notes = report
            .findings
            .iter()
            .filter(|f| f.kind == Kind::PendingRequest);
        let details: Vec<_> = notes.map(|f| &*f.detail).collect();
        assert_eq!(details.len(), 2, "{report:?}");
        assert!(details.iter().any(|d| d.contains("may be a former member")));
        assert!(
            details
                .iter()
                .any(|d| d.contains("a former member asks again"))
        );
        assert!(matches!(
            a.approve(&carol.id(), &carols),
            Err(Error::WasMember)
        ));
        assert_eq!(a.config().members.len(), 1);
        a.approve_with_care(&carol.id(), &carols).unwrap();
        assert_eq!(a.config().members.len(), 2);
    }

    #[test]
    fn one_foreign_config_does_not_stop_asking() {
        let (world, other, bob) = (World::new(), World::new(), Person::new());
        let _a = world.create();
        let b = other.create();
        // Anybody who can write to the folder puts a configuration of
        // another storage there.
        put_config(&world, b.config());
        let id = world.id();
        let left = leave_request(&world.disk, &bob.identity, None, 5, Some(&id));
        assert!(left.is_ok(), "{:?}", left.err());
    }

    #[test]
    fn request_of_a_newer_format_is_not_foreign() {
        let world = World::new();
        let mut a = world.create();
        let stem = "ab".repeat(16);
        // Version 2 of the request, of a newer client.
        a.changes.store().put_request(&stem, &[0x81, 0x02]).unwrap();
        // And one of this version of which only the start has arrived.
        let bob = Person::new();
        let whole = Request::new(world.id(), &bob.identity, 1, None).unwrap();
        let store = a.changes.store();
        store
            .put_request(&whole.stem(), &whole.encode()[..4000])
            .unwrap();
        let report = a.check(false).unwrap();
        let mut found: Vec<_> = report.findings.iter().map(|f| (f.kind, f.fix())).collect();
        found.sort_by_key(|(kind, _)| kind.name());
        let expected = [(Kind::Foreign, Fix::None), (Kind::NewerRequest, Fix::None)];
        assert_eq!(found, expected, "{report:?}");
        assert!(Kind::NewerRequest.is_note());
        for finding in &report.findings {
            assert!(a.repair(finding).is_err());
        }
        assert_eq!(a.changes.store().requests().unwrap().items.len(), 2);
        assert_eq!(a.requests().unwrap(), Requests::default());
    }

    #[test]
    fn joining_is_finished_only_with_slots_that_open() {
        let (world, bob, eve) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        leave_request(&world.disk, &bob.identity, None, 5, None).unwrap();
        a.approve(&bob.id(), &fingerprint(&bob.identity)).unwrap();
        let mut b = accept(&world, &bob);
        let inviter = fingerprint(&world.identity());
        // A slot that was made for other keys, by a mistake of the caller.
        let finished = b.finish_joining(&inviter, |me| {
            let wrong = SlotPayload {
                root: Secret::from_bytes(*me.root.expose()),
                identity: Identity::from_seed(&eve.identity.seed()),
            };
            Ok(vec![password_slot("pw", &wrong)?])
        });
        assert!(finished.is_err() && b.is_joining());
    }

    #[test]
    fn listing_requests_has_a_bound() {
        let world = World::new();
        let a = world.create();
        for i in 0..3000u32 {
            let stem = format!("{i:032x}");
            a.changes.store().put_request(&stem, &[7; 8192]).unwrap();
        }
        // Behind them all, a real one.
        let bob = Person::new();
        let real = Request::new(world.id(), &bob.identity, 1, None).unwrap();
        let last = "ff".repeat(16);
        world
            .disk
            .create(&layout::request_path(&last), &real.encode())
            .unwrap();
        // The listing, and then no more than that many files.
        world.disk.fail_read_after(1 + MOST_READ);
        let found = a.requests().unwrap();
        assert_eq!((found.shown.len(), found.hidden), (0, 3001 - MOST_READ));
    }

    #[test]
    fn who_added_is_asked_anew_when_somebody_comes_back() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let alice = fingerprint(&world.identity());
        assert_eq!(a.who_added(&a.own_id()).unwrap(), Some(alice));
        assert_eq!(a.who_added(&bob.id()).unwrap(), None);
        // Each has a password of their own: the same one would open the
        // slot of whoever comes first.
        for (person, password) in [(&bob, "of bob"), (&carol, "of carol")] {
            leave_request(&world.disk, &person.identity, None, 5, None).unwrap();
            a.approve(&person.id(), &fingerprint(&person.identity))
                .unwrap();
            let mut joined = accept(&world, person);
            let own = |me: &SlotPayload| Ok(vec![password_slot(password, me)?]);
            assert!(joined.finish_joining(&alice, own).unwrap());
        }
        a.refresh().unwrap();
        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(a.who_added(&carol.id()).unwrap(), Some(alice));
        drop(a);

        // Bob asks again with new keys, from the device that knows the
        // storage, and this time Carol lets him in.
        let again = Identity::generate();
        let print = fingerprint(&again);
        leave_request(&world.disk, &again, None, 9, None).unwrap();
        let key = Key::Password {
            password: "of carol",
            keyfile: None,
            max_memory_kib: u32::MAX,
            max_attempts: crate::USUAL_ATTEMPTS,
        };
        let mut c = Storage::open(&world.disk, &carol.local, &world.id(), &key).unwrap();
        c.approve(&again.id(), &print).unwrap();
        let carols = fingerprint(&carol.identity);
        drop(c);
        let key = Key::Identity(&again);
        let mut b = Storage::open(&world.disk, &bob.local, &world.id(), &key).unwrap();
        assert!(b.is_joining());
        assert_eq!(b.who_added(&again.id()).unwrap(), Some(carols));
        // Not Alice, who added him the first time.
        let refused = b.finish_joining(&alice, |_| panic!("not compared"));
        assert!(matches!(refused, Err(Error::SignerNotCompared)));
        let own = |me: &SlotPayload| Ok(vec![password_slot("new", me)?]);
        assert!(b.finish_joining(&carols, own).unwrap());

        // If the folder does not show who it was, nobody is taken for it.
        let dave = Person::new();
        leave_request(&world.disk, &dave.identity, None, 9, None).unwrap();
        let before = layout::ConfigName::new(b.config().seq, &b.config().hash());
        b.approve(&dave.id(), &fingerprint(&dave.identity)).unwrap();
        let mut d = accept(&world, &dave);
        world.disk.remove_file(&before.path()).unwrap();
        assert_eq!(d.who_added(&dave.id()).unwrap(), None);
        let own = |me: &SlotPayload| Ok(vec![password_slot("pw", me)?]);
        let refused = d.finish_joining(&print, own);
        assert!(matches!(refused, Err(Error::SignerNotCompared)));
    }
}
