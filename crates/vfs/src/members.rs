//! Who can open the storage.
//!
//! A change of access is a new version of the configuration. Everybody has to
//! receive it: until then a device goes on writing for a revoked member too.

use clatra_core::{
    change::sign_again,
    config::{Config, Member, add_member, replace_slots, rotate, verify_successor},
    header::VerifyingKey,
    memory::Alarm,
    slots::{Identity, KemPublicKey, Slot, SlotPayload, with_root},
    types::{FormatError, Suite},
};
use clatra_storage::{MAX_CONFIG_LEN, Place, disk::Disk, layout::ConfigName};

use crate::{Dir, Error, Notice, Problem, Storage, Why, read::Found};

/// What [`Storage::sign_known_again`] has done.
#[derive(Debug, Default)]
pub struct SignedAgain {
    pub count: u64,
    /// Entries of former members that this device has not seen before the
    /// revocation, for [`Storage::sign_again`]. What is inside such a directory
    /// is not listed.
    pub left: Vec<(Dir, Problem)>,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Gives somebody access to everything, also to the past. Before that
    /// compare the fingerprint of the keys over an independent channel.
    pub fn add_member(&mut self, key: VerifyingKey, kem: KemPublicKey) -> Result<(), Error> {
        self.settle()?;
        let suite = Suite::from_id(self.config.suite_id)?;
        let member = Member::recipient(suite, key, kem, &self.me.root);
        self.publish(&add_member(&self.config, &self.me, member)?)
    }

    /// Replaces all ways in which this person opens the storage, for example
    /// to change the password.
    ///
    /// The old password still opens the earlier versions of the configuration,
    /// and with them the content. If somebody may know it, use
    /// [`Storage::replace_identity`].
    pub fn replace_slots(
        &mut self,
        slots: impl FnOnce(&SlotPayload) -> Result<Vec<Slot>, FormatError>,
    ) -> Result<(), Error> {
        self.change_slots(|me, _| slots(me))
    }

    /// As [`Storage::replace_slots`], to change one way and keep the others:
    /// `slots` also gets the ways there are now, read after the storage was
    /// brought up to date. Read earlier, they could put back what another
    /// device has replaced meanwhile, a recovery key for example.
    pub fn change_slots(
        &mut self,
        slots: impl FnOnce(&SlotPayload, &[Slot]) -> Result<Vec<Slot>, FormatError>,
    ) -> Result<(), Error> {
        self.settle()?;
        let slots = slots(&self.me, self.own_slots())?;
        self.publish(&replace_slots(&self.config, &self.me, slots)?)
    }

    /// Sets the ways in of somebody who has none but their keys, as after
    /// [`Storage::choose_branch`] left the branch their password was set in.
    /// `WrongKey` if this person has another way in by now, read after the
    /// storage was brought up to date: a password set on another device
    /// meanwhile is the one to use, and is not replaced. Nothing is stored
    /// then.
    pub fn set_first_ways(
        &mut self,
        slots: impl FnOnce(&SlotPayload) -> Result<Vec<Slot>, FormatError>,
    ) -> Result<(), Error> {
        self.settle()?;
        let is_recipient = |slot: &Slot| matches!(slot, Slot::Recipient { .. });
        if !self.own_slots().iter().all(is_recipient) {
            return Err(Error::WrongKey);
        }
        let slots = slots(&self.me)?;
        self.publish(&replace_slots(&self.config, &self.me, slots)?)
    }

    /// Takes access away. What these members could read before they may have
    /// kept; what is written from now on they cannot read, except for names.
    ///
    /// Afterwards their entries do not open until they are signed again: call
    /// [`Storage::sign_known_again`].
    ///
    /// `MembersChanged` if the list of members is no longer the one of
    /// [`Storage::config`]: whoever is to be revoked may have added somebody
    /// just now.
    pub fn revoke(&mut self, members: &[[u8; 32]]) -> Result<(), Error> {
        self.settle_with_same_members()?;
        let (next, _) = rotate(&self.config, &self.me, members)?;
        self.publish(&next)
    }

    /// Makes new keys for this person and revokes the old ones, for example
    /// if somebody may know the password. `slots` returns the ways to open the
    /// storage with the new keys. Other devices of this person have to be
    /// opened with them too. Entries have to be signed again as after
    /// [`Storage::revoke`].
    ///
    /// Whoever knew the password could also add members: look at the list
    /// first and revoke strangers afterwards.
    ///
    /// If this fails half way, both keys are valid, also after
    /// `MembersChanged`: go on with the new ones and revoke the old ones.
    pub fn replace_identity(
        &mut self,
        slots: impl FnOnce(&SlotPayload) -> Result<Vec<Slot>, FormatError>,
    ) -> Result<(), Error> {
        self.settle_with_same_members()?;
        let old = self.me.identity.id();
        let me = SlotPayload {
            root: clatra_core::Secret::from_bytes(*self.me.root.expose()),
            identity: Identity::generate(),
        };
        let member = Member {
            verifying_key: me.identity.signing.verifying_key(),
            kem_public: me.identity.kem.public_key(),
            slots: slots(&me)?,
        };
        if member.slots.is_empty() {
            return Err(FormatError::InvalidSuccessor.into());
        }
        let next = add_member(&self.config, &self.me, member)?;
        check_opens(&next, &me.identity)?;
        self.publish(&next)?;
        self.me = me;
        self.revoke(&[old])
    }

    /// Signs the entries of former members again that this device knew before
    /// the revocation, in all directories. Let one person do this: entries
    /// signed by two of them at the same time are a conflict.
    ///
    /// It can be repeated if it was interrupted.
    pub fn sign_known_again(&mut self) -> Result<SignedAgain, Error> {
        let mut result = SignedAgain::default();
        let mut open = vec![self.root()];
        while let Some(dir) = open.pop() {
            let mut listing = self.list(&dir)?;
            let known = |p: &Problem| matches!(p.why, Why::FormerMember { is_known: true });
            let (signed, others): (Vec<_>, Vec<_>) = listing.problems.into_iter().partition(known);
            for problem in &signed {
                self.sign_again(&dir, problem)?;
                result.count += 1;
            }
            if !signed.is_empty() {
                listing = self.list(&dir)?;
                listing.problems.clear();
            }
            let is_former = |p: &Problem| matches!(p.why, Why::FormerMember { .. });
            let left = others.into_iter().filter(is_former);
            result.left.extend(left.map(|p| (dir.clone(), p)));
            for item in &listing.items {
                match self.enter(&dir, item) {
                    Ok(inner) => open.push(inner),
                    Err(Error::NotADirectory) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(result)
    }

    /// Signs an entry of a former member again, see [`Why::FormerMember`]. If
    /// it was not known, only after a human has looked at it: a former member
    /// can still make entries that look as if they were from before.
    ///
    /// `Changed` if it is no longer the entry that was shown.
    pub fn sign_again(&mut self, dir: &Dir, problem: &Problem) -> Result<(), Error> {
        self.finish_changes()?;
        let store = self.changes.store();
        let bytes = store.read_entry(dir.id(), &problem.disk_name)?;
        let (found, signer) = self.open_former(dir, &problem.disk_name, &bytes)?;
        let (entry, name, meta, hash): Found = found;
        if problem.hash != Some(hash) {
            return Err(clatra_storage::Error::Changed.into());
        }
        let file_id = entry.header.file_id;
        // An old entry can be put back here as anywhere else.
        match self.state.memory().check(&entry, &meta) {
            Ok(()) | Err(Alarm::Reused) => {}
            Err(alarm) => return Err(Error::Alarm(alarm)),
        }
        let (enc_name, _) = self.disk_name(dir, &name)?;
        let target = self.target_at(&file_id, dir, &enc_name, 0);
        let entry = sign_again(&target, &entry, &signer.key)?;
        self.state.reserve(&entry)?;
        let place = Place {
            dir_id: *dir.id(),
            name: &problem.disk_name,
            current: Some(hash),
            file_id,
        };
        self.changes.put(&place, &entry.encode())?;
        self.remember(&entry, &meta)
    }

    /// Makes sure that the configuration here is the latest one and that there
    /// is nothing to decide about it.
    pub(crate) fn settle(&mut self) -> Result<(), Error> {
        self.finish_changes()?;
        self.refresh()?;
        if self.fork().is_some() || self.is_behind() {
            return Err(Error::Unsettled);
        }
        Ok(())
    }

    pub(crate) fn settle_with_same_members(&mut self) -> Result<(), Error> {
        let ids = |config: &Config| -> Vec<_> { config.members.iter().map(Member::id).collect() };
        let before = ids(&self.config);
        self.settle()?;
        if ids(&self.config) != before {
            return Err(Error::MembersChanged);
        }
        Ok(())
    }

    /// Stores a new version and goes on with it.
    pub(crate) fn publish(&mut self, next: &Config) -> Result<(), Error> {
        verify_successor(&self.config, next)?;
        check_opens(next, &self.me.identity)?;
        let bytes = next.encode();
        if bytes.len() as u64 > MAX_CONFIG_LEN {
            // Nobody would read it.
            return Err(FormatError::TooLarge.into());
        }
        let hash = next.hash();
        let name = ConfigName::new(next.seq, &hash);
        self.changes.store().put_config(&name, &bytes)?;
        let before = self.notices.len();
        self.refresh()?;
        if self.config.hash() != hash {
            return Err(Error::Unsettled);
        }
        // The only step taken is this version: nobody else changed members.
        let mut index = 0;
        self.notices.retain(|notice| {
            index += 1;
            index <= before || !matches!(notice, Notice::Members { .. })
        });
        // Only if accepted at once: while it waited, a former member could
        // have made entries that this device takes in.
        self.state.add_published(hash);
        Ok(self.state.save()?)
    }
}

/// Every slot of a person has to lead to the root, or they could lock
/// themselves out.
fn check_opens(config: &Config, identity: &Identity) -> Result<(), FormatError> {
    let id = identity.id();
    let member = config.members.iter().find(|m| m.id() == id);
    let suite = Suite::from_id(config.suite_id)?;
    for slot in &member.ok_or(FormatError::NotAMember)?.slots {
        let me = with_root(suite, Identity::from_seed(&identity.seed()), slot)?;
        config.open(&me)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        entry::EntryFile,
        slots::{Argon2Params, seal_password_slot, seal_recipient_slot},
    };
    use clatra_storage::testing::{Fault, TestDisk};

    use super::*;
    use crate::{
        Key, Notice,
        testing::{Person, Test, World, put_file},
    };

    fn write(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) {
        let mut edit = match s.get(dir, name) {
            Ok(item) => s.edit_file(dir, &item).unwrap(),
            Err(_) => s.create_file(dir, name).unwrap(),
        };
        s.write(&mut edit, 0, content).unwrap();
        s.commit(&mut edit, 1, u64::MAX).unwrap();
    }

    fn read(s: &mut Test<'_>, dir: &Dir, name: &str) -> Result<Vec<u8>, Error> {
        let item = s.get(dir, name)?;
        let content = s.open_file(&item)?;
        s.read(&content, 0, 100)
    }

    fn is_known(s: &mut Test<'_>, dir: &Dir) -> Vec<bool> {
        let problems = s.list(dir).unwrap().problems.into_iter();
        let known = problems.map(|p| match p.why {
            Why::FormerMember { is_known } => is_known,
            why => panic!("{why:?}"),
        });
        known.collect()
    }

    #[test]
    fn member_reads_and_writes_until_revoked() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        write(&mut a, &root, "old", b"old");
        let mut b = bob.join(&world, &mut a);
        assert_eq!(read(&mut b, &root, "old").unwrap(), b"old");
        write(&mut b, &root, "from b", b"b");
        assert_eq!(read(&mut a, &root, "from b").unwrap(), b"b");
        assert!(matches!(
            bob.add(&mut a),
            Err(Error::Format(FormatError::InvalidSuccessor))
        ));

        a.revoke(&[bob.id()]).unwrap();
        assert_eq!((a.config().epoch, a.config().members.len()), (1, 1));
        write(&mut a, &root, "new", b"secret");
        assert!(matches!(b.get(&root, "new"), Err(Error::NewerConfig)));
        assert!(matches!(b.refresh(), Err(Error::Revoked)));
        assert!(matches!(
            a.revoke(&[bob.id()]),
            Err(Error::Format(FormatError::NotAMember))
        ));
        let me = world.identity().id();
        assert!(matches!(
            a.revoke(&[me]),
            Err(Error::Format(FormatError::InvalidSuccessor))
        ));
    }

    #[test]
    fn known_entries_are_signed_again_and_others_wait_for_a_human() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let item = b.create_dir(&root, "d", 7).unwrap();
        let d = b.enter(&root, &item).unwrap();
        write(&mut b, &d, "known", b"1");
        b.create_link(&d, "link", "x", 8).unwrap();
        write(&mut b, &d, "unseen", b"2");
        let before = a.get(&root, "d").unwrap();
        a.get(&d, "known").unwrap();
        let link = a.get(&d, "link").unwrap();

        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(is_known(&mut a, &root), [true]);
        assert!(matches!(a.get(&root, "d"), Err(Error::FormerMember)));
        // It is not overwritten either.
        assert!(matches!(
            a.create_file(&root, "d").err(),
            Some(Error::FormerMember)
        ));
        let result = a.sign_known_again().unwrap();
        assert_eq!(result.count, 3);
        let after = a.get(&root, "d").unwrap();
        assert_eq!(
            (after.meta.clone(), after.version()),
            (before.meta.clone(), 2)
        );
        assert_eq!(a.get(&d, "link").unwrap().meta, link.meta);
        assert_eq!(read(&mut a, &d, "known").unwrap(), b"1");

        let [(dir, problem)] = &result.left[..] else {
            panic!("{:?}", result.left)
        };
        assert_eq!((dir, problem.name.as_deref()), (&d, Some("unseen")));
        assert!(matches!(a.get(&d, "unseen"), Err(Error::FormerMember)));
        a.sign_again(dir, problem).unwrap();
        assert_eq!(read(&mut a, &d, "unseen").unwrap(), b"2");
        // It is not signed a second time.
        assert!(a.sign_again(dir, problem).is_err());
        let again = a.sign_known_again().unwrap();
        assert!(again.count == 0 && again.left.is_empty());
        // The first new content gets a new key.
        write(&mut a, &d, "known", b"3");
        assert_eq!(a.get(&d, "known").unwrap().entry.header.epoch, 1);
    }

    #[test]
    fn former_member_cannot_slip_in_a_forgery() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        write(&mut b, &root, "x", b"first");
        let first = b.get(&root, "x").unwrap();
        write(&mut b, &root, "x", b"second");
        a.get(&root, "x").unwrap();
        a.revoke(&[bob.id()]).unwrap();

        // Made after the revocation, for the past epoch.
        put_file(&b, &root, "forged", b"!", 0);
        let mut known = is_known(&mut a, &root);
        known.sort_unstable();
        assert_eq!(known, [false, true]);
        // An older entry is not even signed if a human agrees.
        let store = a.changes.store();
        let bytes = first.entry.encode();
        store
            .put_entry(root.id(), first.disk_name(), &bytes)
            .unwrap();
        let problems = a.list(&root).unwrap().problems;
        let old = problems.iter().find(|p| p.name.as_deref() == Some("x"));
        let old = old.unwrap();
        assert!(matches!(old.why, Why::Alarm(Alarm::Rollback)));
        assert!(matches!(
            a.accept(
                &root,
                old,
                clatra_core::memory::Acceptance::PossibleRollback
            ),
            Err(Error::FormerMember)
        ));
        assert!(matches!(
            a.sign_again(&root, old),
            Err(Error::Alarm(Alarm::Rollback))
        ));
        // Something else was put there since it was shown.
        let forged = problems
            .iter()
            .find(|p| p.name.as_deref() == Some("forged"));
        put_file(&b, &root, "forged", b"?", 1);
        assert!(matches!(
            a.sign_again(&root, forged.unwrap()),
            Err(Error::Storage(clatra_storage::Error::Changed))
        ));
        // Nobody who never was a member gets this far.
        let item = a.find_former(&root, "forged");
        let mut stranger = item.clone();
        stranger.header.signer = [9; 32];
        let store = a.changes.store();
        let name = a.disk_name(&root, "forged").unwrap().1;
        store
            .put_entry(root.id(), &name, &stranger.encode())
            .unwrap();
        assert!(matches!(
            a.get(&root, "forged"),
            Err(Error::Format(FormatError::NotAMember))
        ));
    }

    impl Test<'_> {
        fn find_former(&self, dir: &Dir, name: &str) -> EntryFile {
            let disk_name = self.disk_name(dir, name).unwrap().1;
            let bytes = self.changes.store().read_entry(dir.id(), &disk_name);
            EntryFile::decode(&bytes.unwrap()).unwrap()
        }
    }

    #[test]
    fn trace_of_a_file_waiting_for_a_signature_is_no_alarm() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        write(&mut a, &root, "x", b"1");
        let old = b.get(&root, "x").unwrap();
        b.rename(&root, &old, &root, "y", 1).unwrap();
        a.get(&root, "y").unwrap();
        let store = a.changes.store();
        let bytes = old.entry.encode();
        store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();
        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(is_known(&mut a, &root), [true]);
        a.sign_known_again().unwrap();
        assert_eq!(read(&mut a, &root, "y").unwrap(), b"1");
    }

    fn password<'a>(password: &'a str) -> Key<'a> {
        Key::Password {
            password,
            keyfile: None,
            max_memory_kib: Argon2Params::MIN_M_KIB,
            max_attempts: crate::USUAL_ATTEMPTS,
        }
    }

    fn slot(password: &str, me: &SlotPayload) -> Result<Vec<Slot>, FormatError> {
        let params = Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [1; 16],
        };
        Ok(vec![seal_password_slot(
            Suite::Aes256Gcm,
            password,
            None,
            params,
            me,
        )?])
    }

    #[test]
    fn password_and_identity_are_replaced() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        write(&mut s, &root, "x", b"1");
        let first = s.me.identity.id();
        s.replace_slots(|me| slot("one", me)).unwrap();
        assert_eq!(s.me.identity.id(), first);
        assert!(matches!(
            s.replace_slots(|_| Ok(Vec::new())),
            Err(Error::Format(FormatError::InvalidSuccessor))
        ));
        assert!(matches!(
            s.replace_identity(|_| Ok(Vec::new())),
            Err(Error::Format(FormatError::InvalidSuccessor))
        ));
        assert_eq!((s.config().seq, s.me.identity.id()), (1, first));
        drop(s);
        let open = |key| Storage::open(&world.disk, &world.local, &world.id(), &key);
        let mut s = open(password("one")).unwrap();

        s.replace_identity(|me| slot("two", me)).unwrap();
        assert_ne!(s.me.identity.id(), first);
        assert_eq!((s.config().epoch, s.config().members.len()), (1, 1));
        assert_eq!(s.sign_known_again().unwrap().count, 1);
        assert_eq!(read(&mut s, &root, "x").unwrap(), b"1");
        drop(s);
        assert!(matches!(open(password("one")).err(), Some(Error::WrongKey)));
        let mut s = open(password("two")).unwrap();
        assert_eq!(read(&mut s, &root, "x").unwrap(), b"1");
    }

    #[test]
    fn access_is_not_changed_while_a_fork_waits() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let mut b = bob.join(&world, &mut a);
        // Both at once: neither has seen the other version.
        let (next, _) = rotate(&b.config, &b.me, &[]).unwrap();
        a.revoke(&[bob.id()]).unwrap();
        let name = ConfigName::new(next.seq, &next.hash());
        b.changes.store().put_config(&name, &next.encode()).unwrap();
        assert!(matches!(b.refresh(), Ok(())));
        assert!(b.fork().is_some());
        let stored = || a.changes.store().configs().unwrap().items.len();
        let before = stored();
        assert!(matches!(carol.add(&mut b), Err(Error::Unsettled)));
        assert_eq!(stored(), before);
    }

    #[test]
    fn change_made_at_the_same_moment_is_reported() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        drop(bob.join(&world, &mut a));
        let (other, _) = rotate(&a.config, &a.me, &[]).unwrap();
        let name = ConfigName::new(other.seq, &other.hash());
        a.changes
            .store()
            .put_config(&name, &other.encode())
            .unwrap();
        let (next, _) = rotate(&a.config, &a.me, &[bob.id()]).unwrap();
        assert!(matches!(a.publish(&next), Err(Error::Unsettled)));
        assert!(a.fork().is_some());
    }

    #[test]
    fn change_of_access_survives_a_power_loss() {
        for count in 0..200 {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create();
            drop(bob.join(&world, &mut a));
            let root = a.root();
            write(&mut a, &root, "x", b"1");
            world.disk.settle();
            let disk = if count % 2 == 0 {
                &world.disk
            } else {
                &world.local
            };
            disk.fail_after(count / 2, Fault::PowerLoss);
            let result = a.replace_identity(|me| {
                let kem = me.identity.kem.public_key();
                Ok(vec![seal_recipient_slot(Suite::Aes256Gcm, &kem, &me.root)])
            });
            let new = Identity::from_seed(&a.me.identity.seed());
            drop(a);
            world.disk.restart(count as u64);
            world.local.restart(count as u64);
            // The old keys or the new ones open it.
            let old = world.identity();
            let opens = [&old, &new].map(|key| {
                let key = Key::Identity(key);
                Storage::open(&world.disk, &world.local, &world.id(), &key).is_ok()
            });
            assert!(opens.contains(&true), "step {count}: {:?}", result.err());
            if count > 60 && result.is_ok() {
                return;
            }
        }
        panic!("never succeeds");
    }

    fn second_device<'a>(world: &'a World, local: &'a TestDisk) -> Test<'a> {
        let key = world.identity();
        let key = Key::Identity(&key);
        let mut offers = Storage::<_, &TestDisk>::offers(&world.disk, &key, None).unwrap();
        Storage::accept_offer(&world.disk, local, offers.remove(0)).unwrap()
    }

    #[test]
    fn other_device_opens_with_the_new_identity() {
        let world = World::new();
        let mut a = world.create();
        let local = TestDisk::new();
        drop(second_device(&world, &local));
        let seed = std::cell::RefCell::new(None);
        a.replace_identity(|me| {
            *seed.borrow_mut() = Some(me.identity.seed());
            let kem = me.identity.kem.public_key();
            Ok(vec![seal_recipient_slot(Suite::Aes256Gcm, &kem, &me.root)])
        })
        .unwrap();
        let new = Identity::from_seed(seed.borrow().as_ref().unwrap());
        let opened = Storage::open(&world.disk, &local, &world.id(), &Key::Identity(&new));
        let notices = opened.unwrap().take_notices();
        assert!(
            matches!(
                &notices[..],
                [Notice::Members { .. }, Notice::Members { .. }]
            ),
            "{notices:?}"
        );
    }

    #[test]
    fn other_device_opens_with_the_new_password() {
        let world = World::new();
        let mut a = world.create();
        a.replace_slots(|me| slot("one", me)).unwrap();
        let local = TestDisk::new();
        drop(second_device(&world, &local));
        a.replace_identity(|me| slot("two", me)).unwrap();
        let opened = Storage::open(&world.disk, &local, &world.id(), &password("two"));
        assert!(opened.is_ok(), "{:?}", opened.err());
    }

    #[test]
    fn trace_signed_by_a_former_member_is_still_a_trace() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        write(&mut b, &root, "x", b"1");
        let old = b.get(&root, "x").unwrap();
        a.get(&root, "x").unwrap();
        b.rename(&root, &old, &root, "y", 1).unwrap();
        a.get(&root, "y").unwrap();
        // The old header is left, as after an interrupted move.
        let store = a.changes.store();
        let bytes = old.entry.encode();
        store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();
        assert!(a.list(&root).unwrap().problems.is_empty());
        a.create_file(&root, "x").unwrap();

        a.revoke(&[bob.id()]).unwrap();
        let result = a.sign_known_again().unwrap();
        assert_eq!(result.count, 1);
        let left = &result.left;
        let stuck = left.iter().map(|(d, p)| a.sign_again(d, p).err());
        let stuck: Vec<_> = stuck.collect();
        let free = a.create_file(&root, "x").err();
        assert!(
            left.is_empty() && free.is_none(),
            "{left:?} {stuck:?} {free:?}"
        );
    }

    #[test]
    fn forgery_of_the_new_epoch_is_not_signed() {
        use clatra_core::header::sign_header;
        use sha2::{Digest, Sha256};
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        drop(bob.join(&world, &mut a));
        a.revoke(&[bob.id()]).unwrap();
        write(&mut a, &root, "new", b"secret");
        let item = a.get(&root, "new").unwrap();
        assert_eq!(item.entry.header.epoch, 1);

        // Bob does not know the root of epoch 1. He copies what he sees.
        let (enc_name, disk_name) = a.disk_name(&root, "moved by bob").unwrap();
        let mut header = item.entry.header.clone();
        header.signer = bob.id();
        header.version += 1;
        header.enc_name_hash = Sha256::digest(&enc_name).into();
        let forged = EntryFile {
            signature: sign_header(&header, &a.config.vault_id, &bob.identity.signing),
            header,
            long_name: None,
            leaves: item.entry.leaves.clone(),
        };
        let store = a.changes.store();
        store
            .put_entry(root.id(), &disk_name, &forged.encode())
            .unwrap();
        let problems = a.list(&root).unwrap().problems;
        let offered = problems
            .iter()
            .find(|p| matches!(p.why, Why::FormerMember { .. }));
        let signed = offered.map(|p| a.sign_again(&root, p).is_ok());
        let moved = read(&mut a, &root, "moved by bob").ok();
        let there = read(&mut a, &root, "new").is_ok();
        assert!(
            offered.is_none(),
            "offered {:?}, signed {signed:?}, moved {moved:?}, still there {there}",
            offered.map(|p| &p.why)
        );
    }

    #[test]
    fn member_added_with_the_old_keys_between_the_steps_is_noticed() {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        let local = TestDisk::new();
        // Somebody who knows the old password.
        let mut thief = second_device(&world, &local);
        let mallory = Person::new();

        // The two steps of `replace_identity`.
        let old = a.me.identity.id();
        let me = SlotPayload {
            root: clatra_core::Secret::from_bytes(*a.me.root.expose()),
            identity: Identity::generate(),
        };
        let kem = me.identity.kem.public_key();
        let member = Member {
            verifying_key: me.identity.signing.verifying_key(),
            kem_public: me.identity.kem.public_key(),
            slots: vec![seal_recipient_slot(Suite::Aes256Gcm, &kem, &me.root)],
        };
        a.settle().unwrap();
        a.publish(&add_member(&a.config, &a.me, member).unwrap())
            .unwrap();
        a.me = me;
        thief.refresh().unwrap();
        let mut m = mallory.join(&world, &mut thief);
        let result = a.revoke(&[old]);

        write(&mut a, &root, "after", b"secret");
        let _ = m.refresh();
        let leaked = read(&mut m, &root, "after").ok();
        let members = a.config().members.len();
        assert!(
            result.is_err() || members == 1,
            "{result:?}: {members} members, notices {:?}, stranger reads {leaked:?}",
            a.take_notices().len()
        );
    }

    #[test]
    fn slots_that_do_not_open_are_not_published() {
        let world = World::new();
        let mut s = world.create();
        let other = SlotPayload {
            root: clatra_core::Secret::random(),
            identity: Identity::generate(),
        };
        let kem = other.identity.kem.public_key();
        let wrong = seal_recipient_slot(Suite::Aes256Gcm, &kem, &other.root);
        let first = s.replace_slots(|_| Ok(vec![wrong]));
        let second = s.replace_slots(|me| slot("one", me));
        assert!(first.is_err());
        assert!(second.is_ok(), "{first:?} then {second:?}");
    }

    /// The device cannot tell what was made after the revocation.
    #[test]
    fn only_the_device_that_revoked_knows_what_was_before() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let local = TestDisk::new();
        let mut other = second_device(&world, &local);
        write(&mut b, &root, "x", b"1");
        for s in [&mut a, &mut other] {
            s.get(&root, "x").unwrap();
        }
        a.revoke(&[bob.id()]).unwrap();
        other.take_notices();
        other.refresh().unwrap();
        assert!(matches!(
            &other.take_notices()[..],
            [Notice::Members { added, removed, by }]
                if added.is_empty() && removed[..] == [bob.id()] && *by == world.identity().id()
        ));
        assert!(a.take_notices().is_empty());
        assert_eq!(is_known(&mut other, &root), [false]);
        assert_eq!(is_known(&mut a, &root), [true]);
        drop(a);
        assert_eq!(is_known(&mut world.open(), &root), [true]);
    }

    #[test]
    fn unusable_entry_is_discarded_only_if_it_is_the_one_shown() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        write(&mut b, &root, "known", b"1");
        a.get(&root, "known").unwrap();
        let kept = b.find_former(&root, "known");
        a.revoke(&[bob.id()]).unwrap();
        put_file(&b, &root, "forged", b"!", 0);
        let junk = a.disk_name(&root, "junk").unwrap().1;
        let store = a.changes.store();
        store.put_entry(root.id(), &junk, b"junk").unwrap();
        let problems = a.list(&root).unwrap().problems;
        assert_eq!(problems.len(), 3);
        let store = a.changes.store();
        store.put_entry(root.id(), &junk, b"other").unwrap();
        for problem in &problems {
            let result = a.discard(&root, problem);
            assert_eq!(result.is_ok(), problem.disk_name != junk, "{result:?}");
        }
        let problems = a.list(&root).unwrap().problems;
        assert_eq!(problems.len(), 1);
        a.discard(&root, &problems[0]).unwrap();
        assert!(a.list(&root).unwrap().problems.is_empty());
        // What was known is remembered as deleted.
        let known = kept;
        let name = a.disk_name(&root, "known").unwrap().1;
        let store = a.changes.store();
        store.put_entry(root.id(), &name, &known.encode()).unwrap();
        let problems = a.list(&root).unwrap().problems;
        assert!(matches!(
            problems[..],
            [Problem {
                why: Why::Alarm(Alarm::Rollback),
                ..
            }]
        ));
        a.create_file(&root, "junk").unwrap();
    }

    #[test]
    fn entry_made_while_the_own_revocation_waits_is_not_known() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let b = bob.join(&world, &mut a);
        // Bob's version arrives between `settle` and the end of `publish`.
        let (other, _) = rotate(&b.config, &b.me, &[]).unwrap();
        let name = ConfigName::new(other.seq, &other.hash());
        a.changes
            .store()
            .put_config(&name, &other.encode())
            .unwrap();
        let (next, _) = rotate(&a.config, &a.me, &[bob.id()]).unwrap();
        assert!(matches!(a.publish(&next), Err(Error::Unsettled)));
        assert!(a.fork().is_some());
        // He sees his revocation in the folder and makes this.
        put_file(&b, &root, "forged", b"!", 0);
        assert_eq!(a.list(&root).unwrap().items.len(), 1);
        // His version is taken away again.
        a.changes.store().remove_config(&name).unwrap();
        a.refresh().unwrap();
        assert_eq!((a.config().epoch, a.config().members.len()), (1, 1));
        assert_eq!(is_known(&mut a, &root), [false]);
        assert_eq!(a.sign_known_again().unwrap().count, 0);
    }
}
