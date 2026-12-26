//! What a person is told about who has access: what has happened, and what has to
//! happen before anything can be written.

use std::collections::BTreeSet;

use clatra_core::{
    fingerprint::fingerprint_groups,
    people::{Id, Locked, Role, Unheard},
};
use clatra_storage::{Outcome, layout::AccessKind};
use clatra_vfs::{
    BookNews, Error, Fingerprint, Missing, News, NotMade, Notice, Trace, Wait, Waiting, What,
};
use data_encoding::HEXLOWER;

use crate::{access::can_open, alarm::time, failure::Failure, names::escape, session::Open};

/// Of what there can be many, so much is listed. Of the rest only the number is
/// said: anybody who can write to the folder can leave thousands of files.
pub const MOST_SHOWN: usize = 3;

/// A yes is about all the members whom the question names, so of these there are more.
/// Only an Admin can make so many that this is not enough.
const MOST_NAMED: usize = 20;

const ONLY_READS: &str = "You may read this storage, but not change it.";

/// The word for a role in lists and for scripts.
pub fn role_word(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Admin => "admin",
        Role::Editor => "editor",
        Role::Viewer => "viewer",
        Role::Nobody => "nobody",
    }
}

fn a_role(role: Role) -> &'static str {
    match role {
        Role::Owner => "the owner",
        Role::Admin => "an Admin",
        Role::Editor => "an Editor",
        Role::Viewer => "a Viewer",
        Role::Nobody => "no member",
    }
}

/// Of anybody who is or was a member.
pub fn name(storage: &Open, id: &Id) -> String {
    let print = storage.fingerprint_of(id);
    print.map_or("somebody unknown here".into(), |print| {
        fingerprint_groups(&print)
    })
}

/// The first few of them, and how many more there are.
pub fn few(all: impl IntoIterator<Item = String>, between: &str) -> String {
    first(MOST_SHOWN, all, between)
}

pub fn first(most: usize, all: impl IntoIterator<Item = String>, between: &str) -> String {
    let mut all = all.into_iter();
    let mut shown: Vec<String> = all.by_ref().take(most).collect();
    match all.count() {
        0 => {}
        more => shown.push(format!("{more} more")),
    }
    shown.join(between)
}

/// The same with whole sentences, before another one.
fn few_sentences(all: impl IntoIterator<Item = String>) -> String {
    first_sentences(MOST_SHOWN, all)
}

fn first_sentences(most: usize, all: impl IntoIterator<Item = String>) -> String {
    let all: Vec<String> = all.into_iter().collect();
    let end = if all.len() > most { "." } else { "" };
    first(most, all, " ") + end
}

/// The id of a question, as `decide` takes it.
pub fn question_id(id: &[u8; 16]) -> String {
    HEXLOWER.encode(id)
}

/// What is missing and what that can mean, without what can be done about it. Whoever
/// goes on without it goes on without all of it, so everything that matters is here.
pub fn missing_text(waiting: &Waiting, missing: &[Missing]) -> String {
    // One of a later version is there, and waiting for it is of no use.
    let is_there = |trace: &Trace| matches!(trace, Trace::Newer { is_there: true, .. });
    let is_away = |one: &&Missing| !one.traces.iter().any(is_there);
    let away = missing.iter().filter(is_away).count();
    let is_many = |one: &Missing| matches!(one.what, What::AllNamedBy(_));
    let mut told = match away {
        _ if missing.iter().any(is_many) => "Many changes to who has access have not arrived: one \
                                             that is here names more than can be told one by one."
            .to_owned(),
        0 => "Not every change to who has access can be read.".to_owned(),
        1 => "A change to who has access has not arrived.".to_owned(),
        n => format!("{n} changes to who has access have not arrived."),
    };
    // Anybody can leave files that cannot be read. So these come last, and hide nothing.
    let traces = missing.iter().flat_map(|one| &one.traces);
    let (unread, known): (Vec<&Trace>, Vec<&Trace>) =
        traces.partition(|trace| matches!(trace, Trace::Unread { .. }));
    let [known, unread] = [known, unread].map(|traces| -> BTreeSet<String> {
        let texts = traces.into_iter().map(|trace| trace_text(waiting, trace));
        texts.collect()
    });
    let is_all = known.len().max(waiting.left_out.len()) <= MOST_NAMED;
    if !known.is_empty() {
        told = format!("{told} {}", first_sentences(MOST_NAMED, known));
    }
    let since = missing.iter().filter(is_away);
    let since = since.filter_map(|one| one.since_ms).min();
    if let Some(since) = since.and_then(|ms| u64::try_from(ms).ok()) {
        told = format!("{told} Missing here since {}.", time(since));
    }
    told += " It can be the removal of somebody who could then read what you write now.";
    if !waiting.left_out.is_empty() {
        let left_out = waiting.left_out.iter().map(fingerprint_groups);
        told = format!(
            "{told} Whoever knew it gave no new key to {}: it can be about them.",
            first(MOST_NAMED, left_out, ", ")
        );
    }
    if !is_all {
        told += " `clatra decide list --json` names all of them.";
    }
    if !unread.is_empty() {
        told = format!("{told} {}", few_sentences(unread));
    }
    if away < missing.len() {
        told += " Update Clatra.";
    }
    if away > 0 {
        told += " Usually syncing brings it within minutes.";
    }
    // To update alone is no end to it: even a program that could read it has not got it.
    let is_gone = |trace: &Trace| {
        matches!(
            trace,
            Trace::Newer {
                is_there: false,
                ..
            }
        )
    };
    let mut traces = missing.iter().flat_map(|one| &one.traces);
    if traces.any(is_gone) {
        told += " Once it is here again, update Clatra.";
    }
    told
}

/// Why nothing is written now, and who can do what about it.
pub fn waiting_text(waiting: &Waiting) -> String {
    let named = |ids: &mut dyn Iterator<Item = Id>| {
        let names: BTreeSet<_> = ids.filter_map(|id| waiting.name(&id)).collect();
        few(names.into_iter().map(fingerprint_groups), ", ")
    };
    match &waiting.why {
        Wait::Newer(_) => {
            "The owner of this storage uses a newer version of Clatra. This one can read it, \
             but no longer write to it. Update Clatra."
                .into()
        }
        Wait::Missing(missing) => {
            let told = missing_text(waiting, missing);
            match &waiting.question {
                Some(id) => {
                    let id = question_id(id);
                    format!("{told} To go on without it: `clatra decide yes {id}`.")
                }
                None => format!("{told} `clatra decide list` says what you can decide."),
            }
        }
        Wait::NotAWriter(_) => ONLY_READS.into(),
        Wait::Unseen(unseen) => format!(
            "{} Nothing is written until you have seen this. `clatra decide list` shows all of \
             it once, and so does a command that writes, if it is run at a terminal without \
             --password-file and --password-fd.",
            few_sentences(unseen.iter().map(|one| unheard_text(waiting, one)))
        ),
        Wait::NotStored => {
            "A change to who has access is not in the folder yet: this device may not write \
             there, or the disk is full."
                .into()
        }
        Wait::NoRoot {
            admins,
            closed_by: Some(by),
        } => {
            let others = admins.iter().filter(|admin| *admin != by).copied();
            let others = named(&mut others.into_iter());
            let who = match others.is_empty() {
                true => "the owner of the storage".into(),
                false => format!("another Admin ({others})"),
            };
            format!(
                "The last change to who has access, by {}, gave you no key that works, and no \
                 device makes a new one for that by itself. So nothing can be written here. Ask \
                 {who} for any change to who has access: it gives you a new key.",
                named(&mut [*by].into_iter())
            )
        }
        Wait::NoRoot { admins, .. } => {
            let told = "Who has access was changed on two devices at the same time, so a new \
                        key is needed before anything can be written.";
            match admins.is_empty() {
                true => format!(
                    "{told} Nobody is an Admin here, so only the owner can make it, and this \
                     version of the program cannot do that yet."
                ),
                false => format!(
                    "{told} A device of an Admin makes it by itself as soon as it runs: {}.",
                    named(&mut admins.iter().copied())
                ),
            }
        }
        Wait::NotComplete => "The storage is not complete yet.".into(),
        Wait::NotRead => {
            "A file about who has access could not be read just now, neither the copy on this \
             device nor the one in the folder. Try again."
                .into()
        }
        Wait::NotSaved => {
            "What this device has just seen of who has access could not be saved on it. Is \
             there room on the disk of its state directory?"
                .into()
        }
    }
}

/// What an Admin has done that does not count.
pub fn unheard_text(waiting: &Waiting, unheard: &Unheard) -> String {
    let name = |id| {
        let name = waiting.name(id).map(fingerprint_groups);
        name.unwrap_or_else(|| "somebody unknown here".into())
    };
    let (admin, who) = (name(&unheard.admin), name(&unheard.who));
    let wanted = match unheard.wanted {
        Role::Nobody => format!("had removed {who}"),
        role => format!("had made {who} {}", a_role(role)),
    };
    let later = match unheard.names_missing {
        true => {
            " They knew a change to who has access that is not here. Once it arrives, this can \
             count after all."
        }
        false => "",
    };
    format!(
        "{admin} {wanted}, but the owner had ended their time as an Admin and did not know of \
         it. So it does not count: {who} is {} as before.{later}",
        a_role(unheard.now)
    )
}

/// How this device knows that something is missing.
fn trace_text(waiting: &Waiting, trace: &Trace) -> String {
    let by = |id: &Id| waiting.name(id).map(fingerprint_groups);
    match trace {
        Trace::Change(id) | Trace::File { by: id, .. } | Trace::Files { by: id } => {
            let name = by(id).unwrap_or_else(|| "another member".into());
            format!("The device of {name} knew it.")
        }
        Trace::Newer { newer, is_there } => format!(
            "{} has made {} with a newer version of Clatra, which this one cannot read.",
            by(&newer.signer).unwrap_or_else(|| "Somebody".into()),
            if *is_there { "one" } else { "it" }
        ),
        Trace::Unread { path } => format!(
            "The system does not give what is in {}: perhaps it is not downloaded yet.",
            escape(path)
        ),
        Trace::Lost => "This device had it, and its own copy is gone or damaged.".into(),
    }
}

/// For whoever may not write as far as this device knows: a decision would not help
/// them.
pub fn waiting_text_here(storage: &Open, waiting: &Waiting) -> String {
    match &waiting.why {
        Wait::Missing(missing) if storage.role_of(&storage.own_id()) < Role::Editor => {
            let told = missing_text(waiting, missing);
            format!("{told} As far as this device knows without it: {ONLY_READS}")
        }
        _ => waiting_text(waiting),
    }
}

/// Said once after a command that only reads: what it has shown is what this device
/// knows, and that can have changed.
pub fn not_confirmed_text(storage: &Open) -> Option<&'static str> {
    match storage.waits_for_changes()? {
        Wait::Newer(_) => Some(
            "Not confirmed: the owner of this storage uses a newer version of Clatra, which can \
             say something about who has access that this one does not understand. Update Clatra.",
        ),
        _ => Some(
            "Not confirmed: a change to who has access is missing. `clatra decide list` says \
             more.",
        ),
    }
}

/// Said once before something is written, if not every member can read it.
pub fn without_key_text(storage: &Open) -> Option<String> {
    let without = storage.who_cannot_read_new_files();
    let without = few(without.iter().map(fingerprint_groups), ", ");
    (!without.is_empty()).then(|| {
        format!(
            "{without} cannot read what you write now: the last change to who has access gave \
             them no key. It is so until an Admin makes any change to who has access."
        )
    })
}

/// Why a change to who has access was not made.
pub fn not_made(storage: Option<&Open>, why: NotMade) -> Failure {
    match (why, storage) {
        (NotMade::Waits(wait), Some(storage)) => storage.waits(wait).into(),
        (NotMade::Failed(e), _) => e.into(),
        (NotMade::Refused(why), _) => Error::from(why).into(),
        (NotMade::NotForTheOwner, _) => Failure::new(
            "a password never opens the owner, only the identity that you use every day. Sign in \
             with the password that you have, and it can be changed",
        ),
        _ => Failure::new("this takes a decision that this version of the program cannot ask for"),
    }
}

/// What there is to tell. `None` without words for it: then it is nothing new.
///
/// `storage` is not there if it did not open. `is_new` if this folder was in no use
/// here before: then a change that was finished is the one that makes the storage.
pub fn notice_text(storage: Option<&Open>, notice: Notice, is_new: bool) -> Option<String> {
    Some(match notice {
        Notice::StateWasCut => "warning: the local data about this storage was cut short; an old \
                                file put back may go unnoticed this time"
            .into(),
        Notice::SignedIn { who, role } => signed_in_text(&who, role),
        Notice::Members { by, people } => members_text(&by, &people),
        Notice::Access(news) => return news_text(storage, news, is_new),
        Notice::Recovered {
            outcome,
            by,
            path,
            open_to,
            ..
        } => {
            let told = outcome_text(&outcome, path.as_deref());
            let by = by.map(|by| format!(" by {}", fingerprint_groups(&by)));
            let told = format!("an interrupted change{}: {told}", by.unwrap_or_default());
            if open_to.is_empty() {
                return Some(told);
            }
            let names = few(open_to.iter().map(fingerprint_groups), " and ");
            let were = if open_to.len() == 1 { "was" } else { "were" };
            format!(
                "{told}. It was encrypted before {names} {were} removed, so they can read this \
                 version. What is written from now on they cannot. `clatra reencrypt` encrypts \
                 it anew"
            )
        }
        Notice::Finished(count) => format!(
            "an import was interrupted; {count} of its last files and directories were stored \
             now. Run the same import again to have the rest"
        ),
        Notice::UnderOlderRoot(count) => format!(
            "{count} of the files and directories of an interrupted import had been encrypted before \
             somebody was removed, so whoever was removed can read them. What is written from now on \
             they cannot. `clatra reencrypt` encrypts them anew"
        ),
        Notice::Kept(outcome) => {
            let text = outcome_text(&outcome, None);
            format!("a change of this device was not stored: {text}; `clatra check` says more")
        }
        Notice::Reused { name, .. } => format!(
            "warning: '{}' is older than an entry seen under this name before. Usually another \
             device did not know about that one; it can also be an old file put back.",
            escape(&name)
        ),
        Notice::Accepted { by, path } => {
            let by = by.as_ref().map(fingerprint_groups);
            let what = path.map(|path| format!("'{}'", escape(&path)));
            format!(
                "warning: {} has accepted {} on this device, which can be an old file put back. It \
                 is used for you too. If you do not know why, ask them",
                by.as_deref().unwrap_or("somebody else"),
                what.as_deref()
                    .unwrap_or("an entry that cannot be read now"),
            )
        }
        Notice::NotRecovered(error) => {
            format!("interrupted changes could not be finished now ({error}); they are not lost")
        }
    })
}

fn outcome_text(outcome: &Outcome, path: Option<&str>) -> String {
    match outcome {
        Outcome::Applied { name, .. } => format!("finished ({})", escape(path.unwrap_or(name))),
        Outcome::Lost { name, path, .. } => format!(
            "'{}' was changed elsewhere meanwhile, or whoever made this change may not write any \
             more. The version in the storage stays; the data of the change is kept in {path}",
            escape(name)
        ),
        Outcome::Damaged { path } => format!("a damaged journal is kept in {path}"),
    }
}

/// The password is changed, and nobody knows whether another member has the same.
pub fn can_open_others_text(why: &Error) -> String {
    let why = match why {
        Error::TooMuchMemory { needed_kib } => format!(
            "one of theirs needs {} MiB of memory, more than --max-memory allows",
            needed_kib.div_ceil(1024)
        ),
        Error::TooManyPasswords => "there are too many to try them all".into(),
        Error::NotComplete => "a part of the storage has not arrived yet".into(),
        other => other.to_string(),
    };
    format!(
        "warning: it could not be found out whether another member has this password too: {why}. \
         If you did not make it up just now, change it to one that nobody else can have"
    )
}

/// Another device has changed who has access.
/// For whoever signs in at a device that does not remember them.
pub fn signed_in_text(who: &Fingerprint, role: Role) -> String {
    format!("You are {} ({}).", fingerprint_groups(who), role_word(role))
}

fn members_text(by: &Fingerprint, people: &[(Fingerprint, Role)]) -> String {
    let one = |(who, role): &(Fingerprint, Role)| {
        let who = fingerprint_groups(who);
        match role {
            Role::Nobody => format!("{who} was removed"),
            role => format!("{who} is {} now", a_role(*role)),
        }
    };
    format!(
        "ACCESS CHANGED by {}: {}. If you do not know why, somebody may know a password.",
        fingerprint_groups(by),
        few(people.iter().map(one), "; ")
    )
}

fn news_text(storage: Option<&Open>, news: News, is_new: bool) -> Option<String> {
    Some(match news {
        News::Book(news) => book_text(news),
        // Told as what the changes say.
        News::Arrived(_) => return None,
        News::Locked(Locked { by, closed_to, .. }) => {
            let by = storage.map_or("a member".into(), |storage| name(storage, &by));
            let what = match closed_to.is_empty() {
                true => "every older key",
                false => "the new key",
            };
            format!(
                "warning: a change to who has access by {by} does not give you {what}, so some \
                 files may not open here. Their program is faulty, or they mean it: tell the \
                 owner of the storage, and ask another Admin for any change to who has access, \
                 which gives you every key that they have"
            )
        }
        News::Finished { file, is_made } => match (file.kind, is_made) {
            (AccessKind::Change, true) if is_new => {
                let has_key = storage.is_some_and(has_recovery_key);
                let what = match has_key {
                    true => "Your recovery key and password are",
                    false => "Your password is",
                };
                format!("The storage was made after all. {what} in force.")
            }
            (AccessKind::Change, true) => {
                "A change to who has access that was interrupted is made now.".into()
            }
            (AccessKind::Change, false) => {
                "A change to who has access that was interrupted was not made.".into()
            }
            (AccessKind::Ways, true) => "The new password is in force.".into(),
            (AccessKind::Ways, false) => {
                "Changing the password was interrupted, and the old one is still in force.".into()
            }
        },
        News::Replaced(_) => "An earlier change of your password that was interrupted was \
                              replaced by the one after it."
            .into(),
        News::NewRoot(_) => "Made a new key for all members, because who has access was changed \
                             on two devices at the same time."
            .into(),
        News::NoNewRoot(why) => format!(
            "A new key for all members is needed and could not be made: {}",
            not_made(storage, why)
        ),
    })
}

fn has_recovery_key(storage: &Open) -> bool {
    let mut members = storage.members().into_iter();
    members.any(|one| one.role == Role::Owner && can_open(&one))
}

fn book_text(news: BookNews) -> String {
    match news {
        BookNews::PutBack(count) => format!(
            "{} about who has access {} missing in the folder or damaged, and this device has \
             put {} back",
            files(count),
            if count == 1 { "was" } else { "were" },
            if count == 1 { "it" } else { "them" },
        ),
        BookNews::NotPutBack {
            files: count,
            error,
        } => format!(
            "Changes to who has access are missing in the folder ({}), and this device may not \
             put them back: {error}",
            files(count)
        ),
        BookNews::InTheWay { path } => format!(
            "warning: {} is in the place of a file about who has access. Move it away, so that \
             this device can put the file back",
            escape(&path)
        ),
        BookNews::Unread { path } => format!(
            "warning: the system does not give what is in {}: perhaps it is not downloaded yet",
            escape(&path)
        ),
        BookNews::BadCopy(file) => format!(
            "warning: the copy of {} on this device is damaged and not used",
            file.path()
        ),
        BookNews::NotSaved(error) => format!(
            "warning: what this device has seen of who has access could not be saved on it \
             ({error}). So it writes nothing"
        ),
    }
}

fn files(count: usize) -> String {
    match count {
        1 => "1 file".into(),
        n => format!("{n} files"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentence_that_counts_the_others_has_an_end() {
        let told = |count| few_sentences((0..count).map(|n| format!("This is {n}.")));
        assert_eq!(told(3), "This is 0. This is 1. This is 2.");
        assert_eq!(told(5), "This is 0. This is 1. This is 2. 2 more.");
    }
}
