//! Two changes of the access at the same time, and what is left to do after
//! one of them was chosen or a member was revoked: entries that are not
//! encrypted for the current epoch.

use std::collections::{BTreeMap, BTreeSet};

use clap::{Args, Subcommand};
use clatra_core::{
    config::{Config, Member},
    entry::EntryMeta,
    fingerprint::fingerprint_groups,
    history::{Branch, Change, Fork as Waiting},
    slots::{Argon2Params, Slot, SlotPayload, seal_password_slot, seal_recovery_slot},
    types::{FormatError, Secret, Suite},
};
use clatra_vfs::{Dir, Error, Item, OldEntries, OwnChange, Problem, UNFINISHED};
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    access::{Cost, KEY_LOST, new_recovery, prints, sign_known, void},
    check::quote,
    commands::{CHUNK, parent, print_recovery},
    failure::{Failure, NOT_FOUND},
    names::escape,
    secret::{Consent, NewSource},
    session::{Open, Opening, member, parse_signer, report, report_notices},
};

/// For a member whose password is only in the branch that is left, as
/// after a `join finish` at the wrong moment: a password for the branch that
/// is taken. Not needed otherwise.
#[derive(Args)]
pub struct OwnAccess {
    #[command(flatten)]
    new: NewSource,
    #[command(flatten)]
    cost: Cost,
    /// With a new password, make a recovery key too. At a terminal this is
    /// the default.
    #[arg(long, conflicts_with = "no_recovery_key")]
    recovery_key: bool,
    /// Make no recovery key with a new password.
    #[arg(long)]
    no_recovery_key: bool,
}

/// A new password and recovery key, made ready before anything is chosen.
struct NewWays {
    password: Zeroizing<String>,
    params: Argon2Params,
    recovery: Option<Secret<32>>,
    interactive: bool,
}

/// Everything that needs the human or can fail, first. Nobody is asked at a
/// terminal when the password comes from a file.
fn new_ways(open: &Opening, own: &OwnAccess) -> Result<NewWays, Failure> {
    let interactive = open.source.is_interactive();
    if !interactive && own.new.is_interactive() {
        return Err(Failure::new(
            "in the branch that is taken nothing but your keys opens the storage for you, so \
             you need a password there: give it with --new-password-file or \
             --new-password-fd. Nothing was chosen",
        ));
    }
    let with_recovery = match (own.recovery_key, own.no_recovery_key) {
        (true, _) => true,
        (_, true) => false,
        _ if interactive => true,
        _ => {
            return Err(Failure::new(
                "without a terminal, choose --recovery-key or --no-recovery-key for the new \
                 password. Nothing was chosen",
            ));
        }
    };
    let params = own.cost.params(&[])?;
    let password = own.new.password(&open.source)?;
    let recovery = match with_recovery {
        true => Some(new_recovery(interactive)?),
        false => None,
    };
    Ok(NewWays {
        password,
        params,
        recovery,
        interactive,
    })
}

impl NewWays {
    /// Nothing is taken from the branch that was left: whatever is in a
    /// slot there, another member could have put it.
    fn slots(&self, suite: Suite, me: &SlotPayload) -> Result<Vec<Slot>, FormatError> {
        let params = self.params.clone();
        let mut slots = vec![seal_password_slot(suite, &self.password, None, params, me)?];
        if let Some(key) = &self.recovery {
            slots.push(seal_recovery_slot(suite, key, me));
        }
        Ok(slots)
    }

    /// What a run is told that could not store them.
    fn not_stored(&self, error: Error) -> Failure {
        let was_shown = self.recovery.is_some() && self.interactive;
        if matches!(error, Error::WrongKey) {
            // Not a wrong password: the one refusal of setting them.
            let failure = Failure::new(
                "a password was set for you in this branch meanwhile, on another device: it is \
                 the one to use, and it was not replaced. The password you typed now was not \
                 stored",
            );
            return match was_shown {
                true => failure.with(
                    "THE RECOVERY KEY JUST SHOWN IS VOID: it was not put in place, so do not \
                     keep it",
                ),
                false => failure,
            };
        }
        void(error, was_shown, false).with(
            "The branch is taken, but your new password is NOT stored, and nothing but your \
             keys opens the storage for you there. Run the same `clatra fork choose` again, \
             with the password you opened it with now: that works as long as the versions of \
             the branch that was left are in the folder, so nobody must run `clatra fork \
             clean` before",
        )
    }

    fn stored(&self) -> Result<(), Failure> {
        if let Some(key) = &self.recovery
            && !self.interactive
        {
            print_recovery(key, KEY_LOST)?;
        }
        eprintln!(
            "Your new password is in place. The password and the recovery key you had in the \
             branch that was left are void in this one."
        );
        Ok(())
    }
}

/// Never over ways in that another device has set meanwhile.
fn set_ways(storage: &mut Open, ways: &NewWays) -> Result<(), Failure> {
    let suite = Suite::from_id(storage.config().suite_id)?;
    let set = storage.set_first_ways(|me| ways.slots(suite, me));
    // What came up while the human was typing.
    report(storage);
    set.map_err(|e| ways.not_stored(e))?;
    ways.stored()
}

/// Where a run that was stopped between taking a branch and storing the new
/// password has left this member: the password of the branch that was left
/// opened the storage, for this and nothing else.
pub fn finish(
    mut storage: crate::session::OpenAfterLeft,
    open: &Opening,
    own: &OwnAccess,
) -> Result<(), Failure> {
    eprintln!(
        "A branch was taken before, and the run was stopped before your new password was \
         stored. Nothing but your keys opens the storage for you now; this run goes on from \
         there."
    );
    let ways = new_ways(open, own)?;
    let suite = Suite::from_id(storage.config().suite_id)?;
    let set = storage.set_ways(|me| ways.slots(suite, me));
    let notices = storage.take_notices();
    report_notices(storage.config(), notices);
    set.map_err(|e| ways.not_stored(e))?;
    ways.stored()
}

#[derive(Subcommand)]
pub enum Fork {
    /// Shows the branches that wait for a choice: who signed what in each,
    /// which one this device is on, and which one you made yourself.
    Show {
        #[command(flatten)]
        open: Opening,
        /// One object for scripts instead of lines for humans.
        #[arg(long)]
        json: bool,
    },
    /// While a choice waits: what one branch changes, version by version.
    /// After a choice: what the branch that was left has changed about the
    /// access, and the paths of what was written there.
    Changes {
        #[command(flatten)]
        open: Opening,
        /// A branch as `fork show` names it, by number or by id.
        branch: Option<String>,
        /// One object for scripts instead of lines for humans.
        #[arg(long)]
        json: bool,
    },
    /// Takes one branch and leaves the others. Every device has to choose,
    /// and all should choose the same.
    Choose {
        #[command(flatten)]
        open: Opening,
        /// The branch as `fork show` names it, by number or by id. Numbers
        /// differ from device to device, ids do not. Not needed to go on
        /// after a run that took a branch and was stopped before the new
        /// password was stored.
        branch: Option<String>,
        /// Do not ask, also if it is not the branch this device is on or if
        /// another branch removes whoever signed it.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        own: OwnAccess,
    },
    /// Starts a new key epoch after a branch was left, and carries over the
    /// changes of access made there that you name. Needed before files of
    /// that branch can be taken over if it had started an epoch of its own.
    Merge {
        #[command(flatten)]
        open: Opening,
        /// A member whom the branch that was left has removed, to remove
        /// here too.
        #[arg(long, value_name = "FINGERPRINT")]
        remove: Vec<String>,
        /// A member whom the branch that was left has added, to add here
        /// too.
        #[arg(long, value_name = "FINGERPRINT")]
        admit: Vec<String>,
        /// Needed besides to admit somebody whose addition is disputed:
        /// a version in the fork removes them or whoever added them.
        #[arg(long)]
        admit_disputed: bool,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
    /// Takes over what was written in a branch that was left: encrypts it
    /// for the current epoch. Everything, or only the paths given and what
    /// is below them.
    Adopt {
        #[command(flatten)]
        open: Opening,
        /// Paths inside the storage.
        paths: Vec<String>,
        /// Take over although the branch that was left has removed
        /// somebody who is still a member here: they will read it.
        #[arg(long)]
        although_removed: bool,
    },
    /// Deletes the versions of the configuration of the branches that were
    /// left, once nothing written there is left to take over.
    Clean {
        #[command(flatten)]
        open: Opening,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
        /// Delete also what is the only way in of this member, who will
        /// not return to set a new password. Can be given several times.
        #[arg(long, value_name = "FINGERPRINT")]
        lock_out: Vec<String>,
    },
}

/// The first digits of the hash of the first version of a branch: the same
/// on every device, unlike its number.
fn branch_id(branch: &Branch) -> String {
    HEXLOWER.encode(&branch.configs[0].hash()[..4])
}

/// Everybody who is a member anywhere in the fork.
fn people(fork: &Waiting) -> BTreeMap<[u8; 32], &Member> {
    let versions = fork.branches.iter().flat_map(|b| &b.configs);
    let versions = versions.chain([&fork.ancestor]);
    let members = versions.flat_map(|c| &c.members);
    members.map(|m| (m.id(), m)).collect()
}

fn name_of(people: &BTreeMap<[u8; 32], &Member>, id: &[u8; 32]) -> String {
    match people.get(id) {
        Some(member) => fingerprint_groups(&prints(member)),
        None => format!("somebody unknown, {}", &HEXLOWER.encode(id)[..16]),
    }
}

/// One version of a branch, and what it changes against the one before.
struct Step<'a> {
    config: &'a Config,
    added: Vec<[u8; 32]>,
    removed: Vec<[u8; 32]>,
    new_epoch: bool,
    is_sensitive: bool,
}

fn steps<'a>(fork: &'a Waiting, branch: &'a Branch) -> Vec<Step<'a>> {
    let mut seen = BTreeMap::from([(fork.ancestor.hash(), &fork.ancestor)]);
    let mut steps = Vec::new();
    // Predecessors come before successors.
    for config in &branch.configs {
        seen.insert(config.hash(), config);
        let Some(parent) = config.prev_hash.and_then(|h| seen.get(&h).copied()) else {
            continue;
        };
        let ids = |c: &Config| c.members.iter().map(Member::id).collect::<BTreeSet<_>>();
        let (before, after) = (ids(parent), ids(config));
        steps.push(Step {
            config,
            added: after.difference(&before).copied().collect(),
            removed: before.difference(&after).copied().collect(),
            new_epoch: config.epoch != parent.epoch,
            is_sensitive: branch.sensitive.contains(&config.hash()),
        });
    }
    steps
}

/// Whether somebody who signed in this branch is removed in another one.
/// Such a branch may be the attempt of a revoked member to stay.
fn is_disputed(fork: &Waiting, index: usize) -> bool {
    let others = fork
        .branches
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != index);
    let removed: BTreeSet<_> = others.flat_map(|(_, b)| &b.removed).collect();
    let mut signers = fork.branches[index].configs.iter().map(|c| &c.signer);
    signers.any(|s| removed.contains(s))
}

fn is_mine(branch: &Branch, me: &[u8; 32]) -> bool {
    branch.configs.iter().any(|c| c.signer == *me)
}

fn no_fork() -> Failure {
    let mut failure = Failure::new(
        "no fork waits for a choice. What is left of a branch that was left before is shown \
         by `fork changes`",
    );
    failure.set_code(NOT_FOUND);
    failure
}

/// A branch by its number here, or by the start of its id.
fn find_branch(fork: &Waiting, given: &str) -> Result<usize, Failure> {
    let given = given.trim().to_ascii_lowercase();
    let count = fork.branches.len();
    if let Ok(number) = given.parse::<usize>()
        && (1..=count).contains(&number)
    {
        return Ok(number - 1);
    }
    let by_id = |b: &Branch| given.len() >= 4 && branch_id(b).starts_with(&given);
    let mut found = (0..count).filter(|i| by_id(&fork.branches[*i]));
    match (found.next(), found.next()) {
        (Some(index), None) => Ok(index),
        _ => {
            let mut failure = Failure::new(format!(
                "'{}' is none of the {count} branches; see `fork show`",
                escape(&given)
            ));
            failure.set_code(NOT_FOUND);
            Err(failure)
        }
    }
}

fn list(people: &BTreeMap<[u8; 32], &Member>, ids: &[[u8; 32]]) -> String {
    let names: Vec<_> = ids.iter().map(|id| name_of(people, id)).collect();
    names.join(", ")
}

fn print_branch(fork: &Waiting, index: usize, me: &[u8; 32]) {
    let people = people(fork);
    let branch = &fork.branches[index];
    let mut marks = Vec::new();
    if fork.own == Some(index) {
        marks.push("this device is on it");
    }
    if is_mine(branch, me) {
        marks.push("you signed in it");
    }
    let marks = match marks.is_empty() {
        true => String::new(),
        false => format!("  ({})", marks.join("; ")),
    };
    println!("branch {}, id {}{marks}", index + 1, branch_id(branch));
    for step in steps(fork, branch) {
        let mut does = Vec::new();
        if !step.removed.is_empty() {
            does.push(format!("removes {}", list(&people, &step.removed)));
        }
        if !step.added.is_empty() {
            does.push(format!("adds {}", list(&people, &step.added)));
        }
        if step.new_epoch {
            does.push(format!("starts key epoch {}", step.config.epoch));
        }
        if does.is_empty() {
            does.push(match step.is_sensitive {
                true => "changes how another member opens the storage".into(),
                false => "changes how its signer opens the storage".into(),
            });
        }
        println!(
            "  version {} signed by {}: {}",
            step.config.seq,
            name_of(&people, &step.config.signer),
            does.join("; ")
        );
    }
    if is_disputed(fork, index) {
        println!(
            "  ! Somebody who signed here is removed in another branch. Taking this one undoes \
             that removal: it may be how a revoked member tries to stay."
        );
    }
}

fn branch_json(fork: &Waiting, index: usize, me: &[u8; 32]) -> String {
    let people = people(fork);
    let branch = &fork.branches[index];
    let names = |ids: &[[u8; 32]]| {
        let names: Vec<_> = ids.iter().map(|id| quote(&name_of(&people, id))).collect();
        names.join(",")
    };
    let versions: Vec<_> = steps(fork, branch)
        .iter()
        .map(|step| {
            format!(
                "{{\"version\":{},\"signer\":{},\"epoch\":{},\"adds\":[{}],\"removes\":[{}],\
                 \"sensitive\":{}}}",
                step.config.seq,
                quote(&name_of(&people, &step.config.signer)),
                step.config.epoch,
                names(&step.added),
                names(&step.removed),
                step.is_sensitive
            )
        })
        .collect();
    format!(
        "{{\"number\":{},\"id\":\"{}\",\"device_is_on_it\":{},\"signed_by_you\":{},\
         \"signer_removed_elsewhere\":{},\"versions\":[{}]}}",
        index + 1,
        branch_id(branch),
        fork.own == Some(index),
        is_mine(branch, me),
        is_disputed(fork, index),
        versions.join(",")
    )
}

pub fn show(storage: &Open, json: bool) -> Result<(), Failure> {
    let me = storage.own_id();
    let id = HEXLOWER.encode(&storage.config().vault_id);
    let Some(fork) = storage.fork() else {
        match json {
            true => println!("{{\"storage\":\"{id}\",\"fork\":null}}"),
            false => println!(
                "No fork waits for a choice. What is left of a branch that was left before is \
                 shown by `clatra fork changes`."
            ),
        }
        return Ok(());
    };
    let count = fork.branches.len();
    if json {
        let branches: Vec<_> = (0..count).map(|i| branch_json(fork, i, &me)).collect();
        println!(
            "{{\"storage\":\"{id}\",\"fork\":{{\"after_version\":{},\"branches\":[{}]}}}}",
            fork.ancestor.seq,
            branches.join(",")
        );
        return Ok(());
    }
    println!(
        "After version {} the access was changed in {count} ways at the same time. Until one \
         branch is chosen, this device uses the storage as in version {}.",
        fork.ancestor.seq,
        storage.config().seq
    );
    for index in 0..count {
        print_branch(fork, index, &me);
        tell_own(
            &storage.own_changes_in(index)?,
            Own::InBranch,
            &people(fork),
        );
    }
    println!(
        "The format records no time for a version, only its number. Ask the signers what they \
         meant, over another channel than the folder; then `clatra fork choose`, with the same \
         id on every device."
    );
    Ok(())
}

/// Where something is: the paths of the directories that were read, by
/// their ids, as [`OldEntries::paths`] gives them.
struct Paths(BTreeMap<[u8; 16], String>);

impl Paths {
    fn typed(&self, dir: &Dir, name: &str) -> String {
        let parent = self.0.get(dir.id()).map(String::as_str);
        format!("{}{name}", parent.unwrap_or("?/"))
    }

    fn shown(&self, dir: &Dir, name: &str) -> String {
        escape(&self.typed(dir, name))
    }

    /// Whether it is one of the paths given, or below one. All if none is
    /// given.
    fn is_chosen(&self, dir: &Dir, name: &str, chosen: &[String]) -> bool {
        let path = self.typed(dir, name);
        let is_at = |given: &String| {
            let given = given.trim_matches('/');
            let below = path.strip_prefix(given);
            given.is_empty() || below.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        chosen.is_empty() || chosen.iter().any(is_at)
    }
}

fn problem_name(problem: &Problem) -> &str {
    problem.name.as_deref().unwrap_or(&problem.disk_name)
}

fn change_text(change: &Change, people: &BTreeMap<[u8; 32], &Member>) -> String {
    let dispute = match change.disputed {
        true => "  ! DISPUTED: a version in the fork removes them or whoever did this",
        false => "",
    };
    format!(
        "{}  by {}{dispute}",
        fingerprint_groups(&prints(&change.member)),
        list(people, &change.signers)
    )
}

fn change_json(change: &Change, people: &BTreeMap<[u8; 32], &Member>) -> String {
    let signers: Vec<_> = change
        .signers
        .iter()
        .map(|id| name_of(people, id))
        .collect();
    let signers: Vec<_> = signers.iter().map(|name| quote(name)).collect();
    format!(
        "{{\"member\":\"{}\",\"by\":[{}],\"disputed\":{}}}",
        fingerprint_groups(&prints(&change.member)),
        signers.join(","),
        change.disputed
    )
}

/// What cannot be looked into, if anything.
fn unread_text(unread: usize) -> Option<String> {
    (unread > 0).then(|| {
        format!(
            "{} could not be looked into: directories that do not open, or entries that wait \
             for a decision or for syncing. See `clatra check`.",
            count(unread, "entry", "entries")
        )
    })
}

fn count(n: usize, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    }
}

pub fn changes(storage: &mut Open, branch: Option<&str>, json: bool) -> Result<(), Failure> {
    let me = storage.own_id();
    if let Some(fork) = storage.fork() {
        let chosen = match branch {
            Some(given) => vec![find_branch(fork, given)?],
            None => (0..fork.branches.len()).collect(),
        };
        if json {
            let branches: Vec<_> = chosen.iter().map(|i| branch_json(fork, *i, &me)).collect();
            println!("{{\"waits\":true,\"branches\":[{}]}}", branches.join(","));
            return Ok(());
        }
        for index in chosen {
            print_branch(fork, index, &me);
            tell_own(
                &storage.own_changes_in(index)?,
                Own::InBranch,
                &people(fork),
            );
        }
        println!(
            "What was written in a branch can be listed only once it was left: its files do \
             not open with the keys of another. Choose with `clatra fork choose`, then run this \
             again."
        );
        return Ok(());
    }
    if branch.is_some() {
        return Err(no_fork());
    }
    let open = storage.open_changes().map_err(left_damaged)?;
    let own = storage.own_changes_left()?;
    let mut old = storage.old_entries()?;
    let paths = Paths(std::mem::take(&mut old.paths));
    let changed = open.additions.iter().chain(&open.removals);
    let members = storage.config().members.iter();
    let people: BTreeMap<_, _> = members
        .chain(changed.map(|c| &c.member))
        .map(|m| (m.id(), m))
        .collect();
    let path = |(dir, problem): &(Dir, Problem)| paths.shown(dir, problem_name(problem));
    let mut written: Vec<_> = old.other_branch.iter().map(path).collect();
    let mut outsiders: Vec<_> = old.outsiders.iter().map(path).collect();
    written.sort();
    outsiders.sort();
    if json {
        let quoted = |paths: &[String]| {
            let paths: Vec<_> = paths.iter().map(|p| quote(p)).collect();
            paths.join(",")
        };
        let changes = |changes: &[Change]| {
            let changes: Vec<_> = changes.iter().map(|c| change_json(c, &people)).collect();
            changes.join(",")
        };
        println!(
            "{{\"waits\":false,\"added\":[{}],\"removed\":[{}],\"written\":[{}],\
             \"written_by_others\":[{}],\"unread\":{},\"own_access\":[{}]}}",
            changes(&open.additions),
            changes(&open.removals),
            quoted(&written),
            quoted(&outsiders),
            old.unread,
            own_json(&own)
        );
        return Ok(());
    }
    let nothing = open.additions.is_empty()
        && open.removals.is_empty()
        && written.is_empty()
        && outsiders.is_empty()
        && own.is_empty();
    tell_own(&own, Own::Left, &people);
    if nothing {
        println!("Nothing is left of a branch that was left.");
    }
    if !open.additions.is_empty() || !open.removals.is_empty() {
        println!("Changes of access made in the branch that was left; they are not in force:");
        for change in &open.additions {
            println!("  added    {}", change_text(change, &people));
        }
        for change in &open.removals {
            println!("  removed  {}", change_text(change, &people));
        }
        println!(
            "Carry over what you agree with: `clatra fork merge --admit FINGERPRINT --remove \
             FINGERPRINT`. Nobody is added or removed without that."
        );
    }
    if !written.is_empty() {
        println!("Written in the branch that was left; take over with `clatra fork adopt`:");
        for path in &written {
            println!("  {path}");
        }
    }
    if !outsiders.is_empty() {
        println!(
            "Written there by somebody who is no member here. Admit them with `clatra fork \
             merge`, or delete it with `rm`:"
        );
        for path in &outsiders {
            println!("  {path}");
        }
    }
    if let Some(unread) = unread_text(old.unread) {
        println!("{unread}");
    }
    Ok(())
}

fn left_damaged(error: Error) -> Failure {
    match error {
        Error::ConfigDamaged => Failure::from(error).with(
            "A version of the branch that was left is here, but not what joins it to the one \
             in use: wait for syncing",
        ),
        error => error.into(),
    }
}

fn own_json(changes: &[OwnChange]) -> String {
    let name = |change: &OwnChange| match change {
        OwnChange::Password => "\"password\"",
        OwnChange::RecoveryKey => "\"recovery-key-new\"",
        OwnChange::RecoveryKeyRemoved => "\"recovery-key-removed\"",
        OwnChange::ByOther { .. } => "\"changed-by-another-member\"",
        OwnChange::Added { .. } => "\"added\"",
        OwnChange::Removed { .. } => "\"removed\"",
    };
    let names: Vec<_> = changes.iter().map(name).collect();
    names.join(",")
}

/// Where a change of one's own ways in is: in a branch that can still be
/// taken, or in one that was left.
#[derive(Clone, Copy, PartialEq)]
enum Own {
    InBranch,
    Left,
}

/// A change of the password or the recovery key is signed like any other,
/// and is gone with its branch. Nothing else tells: the command that made it
/// said it was done. Only what this person signed is theirs to do again;
/// the same change under another name is a warning.
fn tell_own(changes: &[OwnChange], at: Own, people: &BTreeMap<[u8; 32], &Member>) {
    let name = |id: &[u8; 32]| name_of(people, id);
    let place = match at {
        Own::InBranch => "in this branch",
        Own::Left => "in a branch that was left",
    };
    let indent = match at {
        Own::InBranch => "  ",
        Own::Left => "",
    };
    for change in changes {
        let (what, then) = match change {
            OwnChange::Password => (
                "your password was set or changed",
                "the password from before is in effect, if there was one: run `clatra password` \
                 again",
            ),
            OwnChange::RecoveryKey => (
                "you made a recovery key",
                "that key opens nothing: run `clatra recovery-key new` again, and destroy the \
                 one you wrote down",
            ),
            OwnChange::RecoveryKeyRemoved => (
                "you removed a recovery key",
                "that key opens the storage again: run `clatra recovery-key remove` again",
            ),
            OwnChange::ByOther { signer } => {
                eprintln!(
                    "{indent}WARNING, YOUR OWN ACCESS: {place} your password or recovery key \
                     was changed by a version that you did not sign. Its signer is {}. No \
                     program of the storage does that: ask them over another channel, and if \
                     they did not mean it, their keys are in other hands.",
                    name(signer)
                );
                continue;
            }
            OwnChange::Added { by } => {
                eprintln!(
                    "{indent}YOUR OWN ACCESS: the keys of this device became a member {place}, \
                     in a version signed by {}. A branch without that version does not know \
                     them.",
                    name(by)
                );
                continue;
            }
            OwnChange::Removed { by } => {
                eprintln!(
                    "{indent}YOUR OWN ACCESS: the keys of this device are removed {place}, in \
                     a version signed by {}.",
                    name(by)
                );
                continue;
            }
        };
        match at {
            Own::InBranch => eprintln!(
                "  YOUR OWN ACCESS: {what} in this branch. If another branch is taken, {then}."
            ),
            Own::Left => eprintln!(
                "YOUR OWN ACCESS: {what} in a branch that was left. It is not in effect here \
                 unless you did it again since; if not, {then}."
            ),
        }
    }
}

/// Whether nothing but the keys themselves opens the storage.
fn only_keys(slots: &[Slot]) -> bool {
    slots.iter().all(|s| matches!(s, Slot::Recipient { .. }))
}

/// Members whom another branch removes and this one keeps.
fn kept_against(fork: &Waiting, index: usize) -> Vec<[u8; 32]> {
    let here = &fork.branches[index].removed;
    let others = fork
        .branches
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != index);
    let removed: BTreeSet<_> = others
        .flat_map(|(_, b)| b.removed.iter().copied())
        .collect();
    removed
        .into_iter()
        .filter(|id| !here.contains(id))
        .collect()
}

pub fn choose(
    storage: &mut Open,
    given: Option<&str>,
    consent: Consent,
    open: &Opening,
    own: &OwnAccess,
) -> Result<(), Failure> {
    let me = storage.own_id();
    let fork = storage.fork().cloned().ok_or_else(no_fork)?;
    let given = given.ok_or_else(|| {
        Failure::new("say which branch, by its number or id: see `clatra fork show`")
    })?;
    let index = find_branch(&fork, given)?;
    let is_own = fork.own == Some(index);
    let disputed = is_disputed(&fork, index);
    let kept = kept_against(&fork, index);
    // All of them, so that what is given up is seen next to what is taken.
    for other in 0..fork.branches.len() {
        print_branch(&fork, other, &me);
    }
    eprintln!(
        "Taking branch {} leaves the other one:\n\
         - Who was added or removed there is not carried over by itself. `clatra fork changes` \
         shows it, and `clatra fork merge` carries over what you name.\n\
         - Files written there do not open until somebody who was a member of both takes them \
         over with `clatra fork adopt`. Nothing is deleted.\n\
         - Every other device shows the fork until it has chosen too. Tell the others the id \
         {}: a device that takes another branch cannot work with yours.",
        index + 1,
        branch_id(&fork.branches[index])
    );
    if !kept.is_empty() {
        eprintln!(
            "REMOVED IN ANOTHER BRANCH, AND A MEMBER IN THIS ONE: {}. Whoever removed them had \
             a reason. In this branch they go on reading and writing, until you remove them \
             too with `clatra fork merge --remove`.",
            list(&people(&fork), &kept)
        );
    }
    if !is_own && fork.own.is_some() {
        eprintln!(
            "This device is on another branch. It goes back to version {} and follows this \
             one; what it wrote meanwhile shows up in `clatra fork changes`.",
            fork.ancestor.seq
        );
    }
    // A member whose password is only in the branch that is left, as after
    // a `join finish` at the wrong moment, would be left with nothing but
    // the keys this run holds. They set a new one, and everything about it
    // is settled before the branch is taken.
    let nothing_there = |config: &Config| {
        let mine = config.members.iter().find(|m| m.id() == me);
        mine.is_none_or(|mine| only_keys(&mine.slots))
    };
    let needs_password = !is_own
        && !only_keys(storage.own_slots())
        && fork.branches[index].configs.iter().all(nothing_there);
    let ways = match needs_password {
        true => {
            eprintln!(
                "YOUR OWN ACCESS: in this branch nothing but your keys opens the storage for \
                 you. The password and the recovery key you have are of the branch that is \
                 left, and void in this one. You set a new password now; it is stored right \
                 after the branch is taken."
            );
            Some(new_ways(open, own)?)
        }
        false => None,
    };
    // Staying where the device is, with nobody's removal undone, is what it
    // does anyway. Everything else is a decision about somebody's access.
    if !is_own || disputed || !kept.is_empty() {
        let question = format!("Type yes to take branch {}:", index + 1);
        consent.ask(&question, "nothing was chosen")?;
    }
    let mut dropped = BTreeSet::new();
    for other in (0..fork.branches.len()).filter(|other| *other != index) {
        dropped.extend(storage.own_changes_in(other)?);
    }
    let mut dropped: Vec<_> = dropped.into_iter().collect();
    match storage.choose_branch(index) {
        Err(Error::SignedByRevoked) => {
            return Err(Failure::from(Error::SignedByRevoked).with(
                "Something in that branch is signed by a member whose revocation this device \
                 has accepted, so it is not taken. Nothing was chosen",
            ));
        }
        Err(Error::Revoked) => {
            return Err(Failure::from(Error::Revoked).with(
                "The keys of this device are known only in the branch it is on: you were \
                 added there, or replaced your keys there. Nothing was chosen. Either take \
                 your own branch and carry the changes of the other over with `clatra fork \
                 merge`, or ask a member who is in the other branch to take it and to let \
                 you in again with `clatra fork merge --admit`",
            ));
        }
        chosen => chosen?,
    }
    if only_keys(storage.own_slots()) {
        // Not foreseen only if the branch grew meanwhile.
        let ways = match ways {
            Some(ways) => ways,
            None => new_ways(open, own)?,
        };
        set_ways(storage, &ways)?;
        // Said just now, and there is nothing to run again.
        dropped.retain(|change| *change != OwnChange::Password);
    }
    tell_own(&dropped, Own::Left, &people(&fork));
    eprintln!(
        "This device is on branch {} now, at version {}. Next: `clatra fork changes`.",
        branch_id(&fork.branches[index]),
        storage.config().seq
    );
    Ok(())
}

pub fn merge(
    storage: &mut Open,
    remove: &[String],
    admit: &[String],
    admit_disputed: bool,
    consent: Consent,
) -> Result<(), Failure> {
    if storage.fork().is_some() {
        return Err(Failure::new(
            "a fork waits for a choice: `clatra fork choose` first",
        ));
    }
    let open = storage.open_changes().map_err(left_damaged)?;
    let pick = |given: &[String], among: &[Change], what: &str| {
        let mut ids = Vec::new();
        for text in given {
            let print = parse_signer(text)?;
            let Some(change) = among.iter().find(|c| prints(&c.member) == print) else {
                let mut failure = Failure::new(format!(
                    "{} was not {what} in the branch that was left; see `fork changes`",
                    fingerprint_groups(&print)
                ));
                failure.set_code(NOT_FOUND);
                return Err(failure);
            };
            if !ids.contains(&change.member.id()) {
                ids.push(change.member.id());
            }
        }
        Ok(ids)
    };
    let remove = pick(remove, &open.removals, "removed")?;
    let admit = pick(admit, &open.additions, "added")?;
    let is_disputed = |ids: &[[u8; 32]], among: &[Change]| {
        let mut named = among.iter().filter(|c| ids.contains(&c.member.id()));
        named.any(|c| c.disputed)
    };
    if is_disputed(&admit, &open.additions) {
        eprintln!(
            "WARNING: an addition you carry over is disputed. A version in the fork removes \
             that member or whoever added them, so this may be how somebody revoked gets back \
             in. Ask the others over another channel first."
        );
        // Not by the yes that covers everything else.
        if !admit_disputed {
            return Err(Failure::new(
                "nothing was changed. If you are sure, repeat with --admit-disputed",
            ));
        }
    }
    let left = open.additions.len() + open.removals.len() - remove.len() - admit.len();
    eprintln!(
        "A new key epoch starts: {} removed, {} added. Whoever is added reads everything, also \
         what was written before. {} of access made in the branch that was left not carried \
         over.",
        count(remove.len(), "member is", "members are"),
        count(admit.len(), "member is", "members are"),
        count(left, "change", "changes")
    );
    if !remove.is_empty() || !admit.is_empty() {
        consent.ask("Type yes to go on:", "nothing was changed")?;
    }
    match storage.merge_fork(&remove, &admit) {
        Err(Error::NotFound) => {
            let mut failure = Failure::new("no branch was left: there is nothing to merge");
            failure.set_code(NOT_FOUND);
            return Err(failure);
        }
        merged => merged?,
    }
    eprintln!(
        "Version {} of the configuration, key epoch {}. Next: `clatra fork adopt` for what was \
         written in the branch that was left, then `clatra reencrypt`.",
        storage.config().seq,
        storage.config().epoch
    );
    match remove.is_empty() {
        true => Ok(()),
        false => sign_known(storage),
    }
}

pub fn adopt(storage: &mut Open, chosen: &[String], although: bool) -> Result<(), Failure> {
    // Whoever wrote there after removing somebody did not mean them to
    // read it; here they are still a member.
    let open = storage.open_changes().map_err(left_damaged)?;
    if !open.removals.is_empty() && !although {
        let removed: Vec<_> = open.removals.iter().map(|c| &c.member).collect();
        let removed: Vec<_> = removed
            .iter()
            .map(|m| fingerprint_groups(&prints(m)))
            .collect();
        return Err(Failure::new(format!(
            "the branch that was left has removed {}, who can read everything here. What was \
             written there may not be meant for them. Remove them here too with `clatra fork \
             merge --remove`, or take it over as it is with --although-removed. Nothing was \
             taken over",
            removed.join(", ")
        )));
    }
    let mut done = 0usize;
    let mut failed: Vec<(String, Error)> = Vec::new();
    // The tree is read once. What is in a directory shows up when the
    // directory is taken over, and then only that directory is read.
    let first = storage.old_entries()?;
    let mut paths = Paths(first.paths);
    let (mut outsiders, mut unread) = (first.outsiders.len(), first.unread);
    let mut todo = first.other_branch;
    while let Some((dir, problem)) = todo.pop() {
        let name = problem_name(&problem);
        if !paths.is_chosen(&dir, name, chosen) {
            continue;
        }
        let path = paths.shown(&dir, name);
        let item = match storage.adopt(&dir, &problem, u64::MAX) {
            Ok(item) => item,
            Err(e) => {
                failed.push((path, e));
                continue;
            }
        };
        done += 1;
        eprintln!("taken over: {path}");
        if let Ok(inner) = storage.enter(&dir, &item) {
            let below = format!("{}/", paths.typed(&dir, &item.name));
            let more = storage.old_entries_in(&inner, &below)?;
            paths.0.extend(more.paths);
            outsiders += more.outsiders.len();
            unread += more.unread;
            todo.extend(more.other_branch);
        }
    }
    for (path, error) in &failed {
        eprintln!("! {path}: {error}");
    }
    if failed.iter().any(|(_, e)| matches!(e, Error::Unsettled)) {
        eprintln!(
            "The branch that was left had started a key epoch of its own. Start one here with \
             `clatra fork merge`, then run this again."
        );
    }
    if outsiders > 0 {
        eprintln!(
            "{} written there by somebody who is no member here: see `clatra fork changes`.",
            count(outsiders, "entry was", "entries were")
        );
    }
    if let Some(unread) = unread_text(unread) {
        eprintln!("{unread}");
    }
    match (done, failed.len()) {
        (0, 0) if chosen.is_empty() => eprintln!("Nothing is left to take over."),
        (0, 0) => {
            let mut failure = Failure::new(
                "nothing written in a branch that was left is at these paths; see `fork changes`",
            );
            failure.set_code(NOT_FOUND);
            return Err(failure);
        }
        (done, 0) => eprintln!("Took over {}.", count(done, "entry", "entries")),
        (done, failed) => {
            return Err(Failure::new(format!(
                "took over {}, {} not",
                count(done, "entry", "entries"),
                count(failed, "entry was", "entries were")
            )));
        }
    }
    Ok(())
}

pub fn clean(storage: &mut Open, consent: Consent, lock_out: &[String]) -> Result<(), Failure> {
    if storage.fork().is_some() {
        return Err(Failure::new(
            "a fork waits for a choice: `clatra fork choose` first. Nothing was deleted",
        ));
    }
    let old = storage.old_entries()?;
    let mut blocks = Vec::new();
    if !old.other_branch.is_empty() {
        blocks.push(format!(
            "{} written there not taken over (`clatra fork adopt`)",
            count(old.other_branch.len(), "entry", "entries")
        ));
    }
    if !old.outsiders.is_empty() {
        blocks.push(format!(
            "{} written there by somebody who is no member here (`clatra fork changes`)",
            count(old.outsiders.len(), "entry", "entries")
        ));
    }
    if old.unread > 0 {
        blocks.push(format!(
            "{} that could not be looked into, so what is in them is not known (`clatra check`)",
            count(old.unread, "entry", "entries")
        ));
    }
    if !blocks.is_empty() {
        return Err(Failure::new(format!(
            "the branches that were left are kept, because of {}. Nothing was deleted",
            blocks.join("; ")
        )));
    }
    let open = storage.open_changes().map_err(left_damaged)?;
    let undecided = open.additions.len() + open.removals.len();
    if undecided > 0 {
        eprintln!(
            "{} of access made there not carried over. Afterwards nothing shows them any more: \
             see `clatra fork changes` first.",
            count(undecided, "change", "changes")
        );
    }
    let left = storage.left_versions()?;
    if left.all == 0 {
        eprintln!("There is nothing to delete.");
        return Ok(());
    }
    // Somebody whose only password is in a version that is left gets in
    // through it once more, to set a new one. Nobody is locked out by the
    // way, also not by a device that never showed the fork.
    let mut given_up = Vec::new();
    for text in lock_out {
        let print = parse_signer(text)?;
        let mut members = storage.config().members.iter();
        let Some(id) = members.find(|m| prints(m) == print).map(|m| m.id()) else {
            return Err(Failure::new(format!(
                "{} is no member of the storage: nobody to lock out. Nothing was deleted",
                fingerprint_groups(&print)
            )));
        };
        if !left.waiting.contains(&id) {
            return Err(Failure::new(format!(
                "{} is not locked out by this: the branches that were left do not hold their \
                 only password. Leave --lock-out away for them. Nothing was deleted",
                fingerprint_groups(&print)
            )));
        }
        given_up.push(id);
    }
    let needed: Vec<_> = left
        .waiting
        .iter()
        .filter(|id| !given_up.contains(id))
        .collect();
    if !needed.is_empty() {
        let names: Vec<_> = needed
            .iter()
            .map(|id| member(storage.config(), id))
            .collect();
        return Err(Failure::new(format!(
            "the branches that were left are kept: they hold the only password of {}, who is a \
             member here and has none in this branch yet. They have to run `clatra fork choose` \
             on their device and set a new password; then run this again. Nothing was deleted. \
             If they will not return, give their fingerprint with --lock-out: afterwards \
             nothing but their keys opens the storage for them, and if they have not kept those \
             they can only be removed and asked to join again",
            names.join(", ")
        )));
    }
    for id in &given_up {
        eprintln!(
            "LOCKING OUT {}: the only password they have is in what is deleted.",
            member(storage.config(), id)
        );
    }
    eprintln!(
        "This deletes {} of the configuration, of the branches that were left. A device that \
         is still on such a branch cannot open the storage afterwards: ask whether every \
         device has chosen.",
        count(left.all, "version", "versions")
    );
    if left.closed.is_empty() {
        eprintln!(
            "Your keys open all of them, so you have seen whatever was written under them: \
             nothing is left to take over."
        );
    } else {
        eprintln!(
            "YOUR KEYS DO NOT OPEN {} OF THEM. What others wrote under these you cannot see, \
             and once they are deleted nobody can take it over:",
            left.closed.len()
        );
        for (seq, signer) in &left.closed {
            let by = member(storage.config(), signer);
            eprintln!("  version {seq} signed by {by}");
        }
        eprintln!(
            "Has a member who was in that branch run `clatra fork changes` and `clatra fork \
             adopt` since? Ask them over another channel before you go on."
        );
    }
    consent.ask("Type yes to delete them:", "nothing was deleted")?;
    match storage.remove_left_branches(&given_up) {
        Err(Error::NotEmpty) => Err(Failure::new(
            "something written in a branch that was left has arrived meanwhile; nothing was \
             deleted. See `clatra fork changes`",
        )),
        Err(e) => Err(e.into()),
        Ok(0) => {
            eprintln!("There was nothing to delete.");
            Ok(())
        }
        Ok(n) => {
            eprintln!("Deleted {}.", count(n, "version", "versions"));
            Ok(())
        }
    }
}

/// A file up to this size is written anew in one step, through the journal
/// of this device. A larger one would need that much room there.
const PART: u64 = 64 << 20;

pub fn megabytes(bytes: u64) -> String {
    match bytes {
        0..1_048_576 => format!("{} KiB", bytes.div_ceil(1024)),
        _ => format!("{} MiB", bytes.div_ceil(1_048_576)),
    }
}

/// What a command says about entries under the keys of earlier epochs, if
/// there are any.
pub fn past_text(old: &OldEntries) -> Option<String> {
    (!old.past.is_empty()).then(|| {
        format!(
            "{} ({}) under keys of earlier epochs, which former members know: `clatra reencrypt`",
            count(old.past.len(), "entry is", "entries are"),
            megabytes(old.bytes)
        )
    })
}

/// After somebody was removed: what they can still read if they get at the
/// folder.
pub fn tell_past(storage: &mut Open) -> Result<(), Failure> {
    let old = storage.old_entries()?;
    if let Some(past) = past_text(&old) {
        eprintln!(
            "{past}. Whoever was removed could read these as a member and may have kept them; \
             re-encrypting helps if they did not and can still get at the folder."
        );
    }
    if let Some(unread) = unread_text(old.unread) {
        eprintln!("{unread}");
    }
    Ok(())
}

pub fn reencrypt(storage: &mut Open, path: Option<&str>) -> Result<(), Failure> {
    let chosen: Vec<String> = path.map(str::to_owned).into_iter().collect();
    // A mistyped path must not look like nothing to do.
    if let Some(path) = path
        && !path.trim_matches('/').is_empty()
    {
        let (dir, name) = parent(storage, path)?;
        storage.get(&dir, &name)?;
    }
    let mut old = storage.old_entries()?;
    let paths = Paths(std::mem::take(&mut old.paths));
    let is_chosen = |(dir, item): &&(Dir, Item)| paths.is_chosen(dir, &item.name, &chosen);
    let todo: Vec<_> = old.past.iter().filter(is_chosen).collect();
    let size = |item: &Item| match item.meta {
        EntryMeta::File { size, .. } => size,
        _ => 0,
    };
    let total: u64 = todo.iter().map(|(_, item)| size(item)).sum();
    if todo.is_empty() {
        eprintln!("Nothing here is under keys of an earlier epoch.");
    } else {
        eprintln!(
            "{} to encrypt again, {}. It can be interrupted and repeated: what is done is not \
             done twice.",
            count(todo.len(), "entry", "entries"),
            megabytes(total)
        );
    }
    let (mut done, mut bytes, mut failed) = (0usize, 0u64, 0usize);
    for (number, (dir, item)) in todo.iter().enumerate() {
        let shown = paths.shown(dir, &item.name);
        // An upload that was interrupted is not worth keeping twice.
        if item.name.starts_with(UNFINISHED) {
            eprintln!("! {shown}: an interrupted upload, left as it is; rm removes it");
            continue;
        }
        eprintln!(
            "[{}/{}] {shown}  ({} of {} done)",
            number + 1,
            todo.len(),
            megabytes(bytes),
            megabytes(total)
        );
        let result = match size(item) > PART {
            true => in_parts(storage, dir, item),
            false => storage.reencrypt(dir, item, u64::MAX).map(|_| ()),
        };
        match result {
            Ok(()) => {
                done += 1;
                bytes += size(item);
            }
            Err(Error::Storage(clatra_storage::Error::Changed)) => {
                failed += 1;
                eprintln!(
                    "! {shown}: changed meanwhile, on this or another device; left for the next run"
                );
            }
            Err(e) => {
                failed += 1;
                eprintln!("! {shown}: {e}");
            }
        }
    }
    if done > 0 {
        eprintln!(
            "Encrypted {} again under the keys of epoch {}.",
            count(done, "entry", "entries"),
            storage.config().epoch
        );
    }
    if !old.other_branch.is_empty() {
        eprintln!(
            "{} written in a branch that was left: see `clatra fork changes`.",
            count(old.other_branch.len(), "entry was", "entries were")
        );
    }
    if let Some(unread) = unread_text(old.unread) {
        eprintln!("{unread}");
    }
    match failed {
        0 => Ok(()),
        failed => Err(Failure::new(format!(
            "{} not encrypted again; run it once more",
            count(failed, "entry was", "entries were")
        ))),
    }
}

/// Copies a large file under the current keys to a hidden name, part by
/// part, after removing what an interrupted run has left there, and puts it in the place of the old one only when it is whole: as
/// `put` stores one. An interruption leaves the old file as it was.
fn in_parts(storage: &mut Open, dir: &Dir, item: &Item) -> Result<(), Error> {
    let EntryMeta::File { size, mtime_ms } = item.meta else {
        return Err(Error::NotAFile);
    };
    // The same name every time, so that a run finds what an interrupted one
    // has left, and an upload of `put` is never taken for it.
    let of = Sha256::digest(item.disk_name().as_bytes());
    let hidden = format!("{UNFINISHED}again-{}", HEXLOWER.encode(&of[..8]));
    if let Ok(left) = storage.get(dir, &hidden) {
        storage.remove(dir, &left)?;
    }
    let copied = copy(storage, dir, item, &hidden, size, mtime_ms);
    let replaced = copied.and_then(|new| {
        // Not over something that another device has written meanwhile.
        let now = storage.get(dir, &item.name)?;
        if now.version() != item.version() || now.disk_name() != item.disk_name() {
            return Err(clatra_storage::Error::Changed.into());
        }
        storage.rename(dir, &new, dir, &item.name, mtime_ms)
    });
    if replaced.is_err()
        && let Ok(left) = storage.get(dir, &hidden)
    {
        let _ = storage.remove(dir, &left);
    }
    replaced.map(|_| ())
}

fn copy(
    storage: &mut Open,
    dir: &Dir,
    item: &Item,
    hidden: &str,
    size: u64,
    mtime_ms: i64,
) -> Result<Item, Error> {
    let content = storage.open_file(item)?;
    let mut edit = storage.create_file(dir, hidden)?;
    // Its header first, empty: whatever is stored before the next one then
    // belongs to a file that has a name, and goes when that is removed.
    storage.commit(&mut edit, mtime_ms, u64::MAX)?;
    let mut offset = 0;
    loop {
        let end = size.min(offset + PART);
        while offset < end {
            let len = usize::try_from(end - offset).map_or(CHUNK, |left| left.min(CHUNK));
            let chunk = Zeroizing::new(storage.read(&content, offset, len)?);
            if chunk.is_empty() {
                return Err(Error::Format(clatra_core::types::FormatError::Truncated));
            }
            storage.write(&mut edit, offset, &chunk)?;
            offset += chunk.len() as u64;
        }
        let new = storage.commit(&mut edit, mtime_ms, u64::MAX)?;
        if offset >= size {
            return Ok(new);
        }
        eprintln!("    {} of {}", megabytes(offset), megabytes(size));
    }
}
