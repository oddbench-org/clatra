//! Passwords and recovery keys. They are never command line arguments: those
//! are seen by other users of the machine and kept in shell histories.

use std::{
    cell::RefCell,
    env,
    fs::{File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use clatra_core::types::Secret;
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::failure::Failure;

const RECOVERY_CHECK: &str = "clatra/v1/recovery-check";
/// Longer than any real password, so that a wrong file is not read whole.
const MAX_LEN: usize = 4096;

/// Where a password comes from if not from the terminal.
#[derive(Args, Clone)]
pub struct Source {
    /// Read the password from the first line of this file. On Unix it must
    /// not be readable or writable by the group or by others (chmod 600); on
    /// Windows this is not checked.
    #[arg(long, value_name = "FILE", conflicts_with = "password_fd")]
    pub password_file: Option<PathBuf>,
    /// Read the password from the first line of this open file descriptor.
    #[arg(long, value_name = "N")]
    pub password_fd: Option<u32>,
}

impl Source {
    /// Whether the human is asked at the terminal.
    pub fn is_interactive(&self) -> bool {
        self.password_file.is_none() && self.password_fd.is_none()
    }

    /// Whether somebody reads what is told, if that goes to a terminal. A script can
    /// have one too.
    pub fn is_read_by_a_person(&self, is_terminal: bool) -> bool {
        is_terminal && self.is_interactive()
    }

    /// The password. At the terminal it is asked twice if `confirm`.
    pub fn password(&self, prompt: &str, confirm: bool) -> Result<Zeroizing<String>, Failure> {
        let flags = "--password-file or --password-fd";
        read(
            self.password_file.as_deref(),
            self.password_fd,
            prompt,
            confirm,
            flags,
        )
    }

    /// A recovery key, from the same place as a password would come.
    pub fn recovery_key(&self) -> Result<Secret<32>, Failure> {
        let text = self.password("Recovery key", false)?;
        parse_recovery(&text).ok_or_else(|| Failure::new("this is not a recovery key"))
    }
}

/// Where a new password comes from if not from the terminal.
#[derive(Args, Clone, Default)]
pub struct NewSource {
    /// Read the new password from the first line of this file, which is
    /// checked as --password-file is.
    #[arg(long, value_name = "FILE", conflicts_with = "new_password_fd")]
    pub new_password_file: Option<PathBuf>,
    /// Read the new password from the first line of this open file
    /// descriptor, another one than that of --password-fd.
    #[arg(long, value_name = "N")]
    pub new_password_fd: Option<u32>,
}

impl NewSource {
    /// The new password, asked twice at the terminal. `old` is where the
    /// present one came from.
    pub fn password(&self, old: &Source) -> Result<Zeroizing<String>, Failure> {
        // Whether the second reader goes on where the first one stopped
        // depends on what is behind the descriptor.
        if self.new_password_fd.is_some() && self.new_password_fd == old.password_fd {
            return Err(Failure::new(
                "give the new password on another descriptor than the present one",
            ));
        }
        let flags = "--new-password-file or --new-password-fd";
        let (file, fd) = (self.new_password_file.as_deref(), self.new_password_fd);
        read(file, fd, "New password", true, flags)
    }
}

fn read(
    file: Option<&Path>,
    fd: Option<u32>,
    prompt: &str,
    confirm: bool,
    flags: &str,
) -> Result<Zeroizing<String>, Failure> {
    if let Some(path) = file {
        return first_line(open_private(path)?);
    }
    if let Some(fd) = fd {
        if fd == 0 {
            return Err(Failure::new(
                "the standard input carries file data: give the password on another descriptor",
            ));
        }
        return first_line(open_fd(fd)?);
    }
    if !io::stderr().is_terminal() {
        return Err(Failure::new(format!(
            "no terminal to ask for the password: give {flags}"
        )));
    }
    let ask = |prompt: &str| rpassword::prompt_password(format!("{prompt}: ")).map(Zeroizing::new);
    let tell = |text: &str| eprintln!("{text}");
    Ok(typed(ask, tell, prompt, confirm)?)
}

/// Asks until there is a password, twice the same if `confirm`. An empty
/// one is never taken: Enter pressed by mistake would otherwise leave a
/// storage that anybody opens. `ask` reads a line without showing it.
fn typed(
    mut ask: impl FnMut(&str) -> io::Result<Zeroizing<String>>,
    mut tell: impl FnMut(&str),
    prompt: &str,
    confirm: bool,
) -> io::Result<Zeroizing<String>> {
    loop {
        let first = ask(prompt)?;
        if first.is_empty() {
            tell("A password cannot be empty; try again.");
            continue;
        }
        if !confirm {
            return Ok(first);
        }
        if *first == *ask("Once more")? {
            return Ok(first);
        }
        tell("They differ; try again.");
    }
}

// The directory whose owner is this user, see `open_private`. Of the thread, because the tests run the program many times in one
// process, each with a state directory of its own.
thread_local! {
    static OWN: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Tells whose files passwords may be read from: those of the owner of
/// this directory, which is the state directory that this user has made or
/// was allowed to use.
pub fn trust_owner_of(dir: &Path) {
    OWN.with(|own| *own.borrow_mut() = Some(dir.to_owned()));
}

/// Opens a file with a password. Other users of the machine must not be
/// able to read it, nor to put another password there: it has to be a
/// regular file of this user, closed to everybody else. The file that was
/// opened is looked at, not the name, behind which another file can be put
/// meanwhile.
fn open_private(path: &Path) -> Result<File, Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let no_file = || {
            Failure::new(format!(
                "{} is not a regular file, so who can write to it cannot be told. Nothing was \
                 read from it. For a pipe, give its descriptor with --password-fd",
                path.display()
            ))
        };
        // By the name first: opening a pipe would wait for a writer.
        if !std::fs::metadata(path)?.is_file() {
            return Err(no_file());
        }
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(no_file());
        }
        // The standard library does not tell who this user is. The state
        // directory is theirs.
        let own = OWN.with(|own| own.borrow().as_ref().map(std::fs::metadata));
        let own = own.transpose()?;
        if own.is_some_and(|own| own.uid() != meta.uid()) {
            return Err(Failure::new(format!(
                "{} belongs to another user of this machine, who can change it. Nothing was \
                 read from it",
                path.display()
            )));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(Failure::new(format!(
                "{} can be read or changed by other users of this machine (mode {:03o}). \
                 Nothing was read from it. Close it to them with: chmod 600 {}",
                path.display(),
                meta.mode() & 0o777,
                path.display()
            )));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    Ok(File::open(path)?)
}

#[cfg(unix)]
fn open_fd(fd: u32) -> io::Result<File> {
    File::open(std::path::Path::new("/dev/fd").join(fd.to_string()))
}

#[cfg(not(unix))]
fn open_fd(_: u32) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "--password-fd needs Unix",
    ))
}

/// One byte at a time: a buffer would take what follows, and keep a copy. So would a
/// list that has to grow.
#[expect(clippy::unbuffered_bytes, reason = "a buffer would read past the line")]
pub fn first_line(from: impl Read) -> Result<Zeroizing<String>, Failure> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_LEN));
    for byte in from.take(MAX_LEN as u64).bytes() {
        match byte? {
            b'\n' => break,
            byte => bytes.push(byte),
        }
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(Failure::new("the password is empty"));
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| Failure::new("the password is not UTF-8"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// How a command may get the consent of the human, for whatever cannot be
/// undone. One rule for all of them: `--yes`, or a typed yes at the terminal
/// if the command is run by a human, which it is not when the password comes
/// from a file or a descriptor. A script is never asked: a terminal it
/// happens to have is not its reader.
#[derive(Clone, Copy)]
pub struct Consent {
    pub yes: bool,
    pub interactive: bool,
}

impl Consent {
    pub fn of(source: &Source, yes: bool) -> Consent {
        Consent {
            yes,
            interactive: source.is_interactive(),
        }
    }

    /// `refusal` is what was not done, as the error says it.
    pub fn ask(self, question: &str, refusal: &str) -> Result<(), Failure> {
        if self.yes {
            return Ok(());
        }
        let typed = match self.interactive {
            true => ask(question)?,
            false => None,
        };
        match typed {
            Some(typed) if typed.eq_ignore_ascii_case("yes") => Ok(()),
            Some(_) => Err(Failure::new(refusal)),
            None => Err(Failure::new(format!(
                "{refusal}: nobody to ask. Repeat with --yes if this is what you want"
            ))),
        }
    }
}

/// Asks the human at the terminal, with echo. `None` without a terminal, or if it
/// is gone.
pub fn ask(question: &str) -> Result<Option<Zeroizing<String>>, Failure> {
    let Some((mut input, mut output)) = terminal() else {
        return Ok(None);
    };
    write!(output, "{question} ")?;
    output.flush()?;
    let typed = typed_line(&mut input)?;
    if typed.is_none() {
        // Ctrl-D moves to no new line.
        writeln!(output)?;
    }
    Ok(typed)
}

/// A line from a terminal without the spaces around it, or `None` if the input ends
/// before there is anything. It can be a recovery key, so no copy of it is left. What
/// is too long is cut, and is no answer to anything.
pub fn typed_line(input: &mut impl Read) -> io::Result<Option<Zeroizing<String>>> {
    let mut line = Zeroizing::new([0; MAX_LEN]);
    let mut len = 0;
    while len < MAX_LEN && !line[..len].contains(&b'\n') {
        match input.read(&mut line[len..]) {
            Ok(0) => break,
            Ok(more) => len += more,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let first = line[..len].split(|byte| *byte == b'\n').next();
    let text = std::str::from_utf8(first.unwrap_or_default())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "what was typed is not UTF-8"))?;
    Ok((len > 0).then(|| Zeroizing::new(text.trim().to_owned())))
}

/// Where the human sits. Another one in tests.
pub trait Terminal {
    /// See [`ask`].
    fn ask(&mut self, question: &str) -> Result<Option<Zeroizing<String>>, Failure>;

    /// Asks the terminal to take what was shown off the screen and out of its
    /// history. `false` if it would not understand that.
    fn clear(&mut self) -> io::Result<bool>;

    /// Whether what the program prints is seen here, and does not go to a file or to
    /// another program.
    fn shows_output(&self) -> bool;

    /// Whether what the program prints goes into a file that lies in this folder.
    fn prints_into(&self, folder: &Path) -> bool;

    /// Prints a line with a secret on the standard output.
    fn print(&mut self, line: &str) -> io::Result<()>;
}

/// The one that this program was started from.
pub struct Real;

impl Terminal for Real {
    fn ask(&mut self, question: &str) -> Result<Option<Zeroizing<String>>, Failure> {
        ask(question)
    }

    fn clear(&mut self) -> io::Result<bool> {
        // A console of Windows shows the characters instead, unless some program has
        // changed that.
        let is_able = cfg!(unix)
            && env::var_os("TERM").is_some_and(|name| !name.is_empty() && name != "dumb");
        match terminal() {
            Some((_, mut output)) if is_able => {
                output.write_all(b"\x1b[3J\x1b[2J\x1b[H")?;
                output.flush()?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn shows_output(&self) -> bool {
        io::stdout().is_terminal()
    }

    fn prints_into(&self, folder: &Path) -> bool {
        output::is_in(folder)
    }

    fn print(&mut self, line: &str) -> io::Result<()> {
        if output::leads_nowhere() {
            return Err(io::Error::other("the standard output leads nowhere"));
        }
        // In one piece with its end: then nothing of it stays in the buffer.
        let mut whole = Zeroizing::new(String::with_capacity(line.len() + 1));
        whole.push_str(line);
        whole.push('\n');
        let mut out = io::stdout().lock();
        out.write_all(whole.as_bytes())?;
        out.flush()?;
        output::sync()
    }
}

/// Where the standard output goes, if that is no terminal.
#[cfg(unix)]
mod output {
    use std::{
        fs::{self, DirEntry, File, Metadata},
        io,
        os::{
            fd::AsFd,
            unix::fs::{FileTypeExt, MetadataExt},
        },
        path::Path,
    };

    fn file() -> io::Result<File> {
        Ok(io::stdout().as_fd().try_clone_to_owned()?.into())
    }

    /// What goes into a file is on the disk after this.
    pub fn sync() -> io::Result<()> {
        let out = file()?;
        match out.metadata()?.is_file() {
            true => out.sync_all(),
            false => Ok(()),
        }
    }

    /// Whether that is the device that keeps nothing. It is also what a program gets
    /// that is started without an output.
    pub fn leads_nowhere() -> bool {
        let is_null = |out: &Metadata| {
            let null = fs::metadata("/dev/null");
            out.file_type().is_char_device() && null.is_ok_and(|null| null.rdev() == out.rdev())
        };
        file()
            .and_then(|out| out.metadata())
            .is_ok_and(|out| is_null(&out))
    }

    /// Whether that is a file in this folder. The shell makes it there before the
    /// program runs. Folders in the folder are not looked into.
    pub fn is_in(folder: &Path) -> bool {
        let Ok(out) = file().and_then(|out| out.metadata()) else {
            return false;
        };
        let is_it = |entry: io::Result<DirEntry>| {
            let found = entry.and_then(|entry| entry.metadata());
            found.is_ok_and(|found| (found.dev(), found.ino()) == (out.dev(), out.ino()))
        };
        fs::read_dir(folder).is_ok_and(|mut entries| entries.any(is_it))
    }
}

/// Nothing of it is known: writing to `NUL`, or without an output, succeeds there.
#[cfg(not(unix))]
mod output {
    pub fn sync() -> std::io::Result<()> {
        Ok(())
    }

    pub fn leads_nowhere() -> bool {
        false
    }

    pub fn is_in(_: &std::path::Path) -> bool {
        false
    }
}

#[cfg(unix)]
fn terminal() -> Option<(File, File)> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()?;
    Some((tty.try_clone().ok()?, tty))
}

#[cfg(windows)]
fn terminal() -> Option<(File, File)> {
    let input = OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .ok()?;
    let output = OpenOptions::new().write(true).open("CONOUT$").ok()?;
    Some((input, output))
}

#[cfg(not(any(unix, windows)))]
fn terminal() -> Option<(File, File)> {
    None
}

/// Digits of a recovery key: 52 of the key, and a check group.
const DIGITS: usize = 56;

/// The recovery key as people write it down: base32 of the key and a check
/// group, in groups of four. Every text here has its room from the start: one
/// that grows leaves a copy behind.
pub fn format_recovery(key: &Secret<32>) -> Zeroizing<String> {
    let mut digits = Zeroizing::new(String::with_capacity(DIGITS));
    BASE32_NOPAD.encode_append(key.expose(), &mut digits);
    digits.push_str(&check_group(key));
    let mut text = Zeroizing::new(String::with_capacity(DIGITS / 4 * 5));
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && at % 4 == 0 {
            text.push(' ');
        }
        text.push(digit);
    }
    text
}

/// Spaces, dashes and case do not matter.
pub fn parse_recovery(text: &str) -> Option<Secret<32>> {
    let mut clean = Zeroizing::new(String::with_capacity(text.len()));
    let digits = text.chars().filter(|c| !c.is_whitespace() && *c != '-');
    digits.for_each(|c| clean.push(c.to_ascii_uppercase()));
    if clean.len() != DIGITS || !clean.is_ascii() {
        return None;
    }
    let bytes = Zeroizing::new(BASE32_NOPAD.decode(clean[..52].as_bytes()).ok()?);
    let key = Secret::from_bytes(bytes.as_slice().try_into().ok()?);
    (check_group(&key) == clean[52..]).then_some(key)
}

fn check_group(key: &Secret<32>) -> String {
    let hash = Sha256::new()
        .chain_update(RECOVERY_CHECK)
        .chain_update(key.expose())
        .finalize();
    BASE32_NOPAD.encode(&hash[..3])[..4].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_key_is_read_back_as_written() {
        let key = Secret::random();
        let text = format_recovery(&key);
        assert_eq!(text.split(' ').count(), 14);
        let back = parse_recovery(&text.to_lowercase().replace(' ', "-")).unwrap();
        assert_eq!(back.expose(), key.expose());
    }

    #[test]
    fn mistyped_recovery_key_is_refused() {
        let key = Secret::random();
        let text = format_recovery(&key);
        let first = text.chars().next().unwrap();
        let other = if first == 'A' { 'B' } else { 'A' };
        let typo = format!("{other}{}", &text[1..]);
        assert!(parse_recovery(&typo).is_none());
        assert!(parse_recovery(&text[..text.len() - 1]).is_none());
        // As long in bytes, with a letter where the check group begins.
        let digits = text.replace(' ', "");
        assert!(parse_recovery(&format!("{}é{}", &digits[..51], &digits[53..])).is_none());
    }

    /// What is typed at the prompts, and what the human is told.
    fn typing(lines: &[&str], confirm: bool) -> (Option<String>, Vec<String>) {
        let mut lines = lines.iter();
        let mut told = Vec::new();
        let ask = |_: &str| match lines.next() {
            Some(line) => Ok(Zeroizing::new((*line).to_owned())),
            None => Err(io::ErrorKind::UnexpectedEof.into()),
        };
        let password = typed(
            ask,
            |text| told.push(text.to_owned()),
            "New password",
            confirm,
        );
        (password.ok().map(|p| (*p).clone()), told)
    }

    #[test]
    fn empty_password_is_asked_again() {
        // Enter twice would otherwise be a password, confirmed.
        let (password, told) = typing(&["", "", "real", "real"], true);
        assert_eq!(password.as_deref(), Some("real"));
        assert_eq!(told.len(), 2);
        assert!(told.iter().all(|text| text.contains("cannot be empty")));
        assert_eq!(typing(&["", ""], true).0, None);
        // Also when a storage is opened: an empty one opens nothing.
        assert_eq!(typing(&["", "real"], false).0.as_deref(), Some("real"));
        // A short one is the choice of the human, and spaces are a part.
        assert_eq!(typing(&["a", "a"], true).0.as_deref(), Some("a"));
        assert_eq!(typing(&[" ", " "], true).0.as_deref(), Some(" "));
    }

    #[test]
    fn passwords_that_differ_are_asked_again() {
        let (password, told) = typing(&["one", "two", "one", "one"], true);
        assert_eq!(password.as_deref(), Some("one"));
        assert_eq!(told, ["They differ; try again."]);
    }

    #[test]
    fn script_at_a_terminal_is_no_person() {
        let is_read = |file: Option<&str>, fd, is_terminal| {
            let source = Source {
                password_file: file.map(PathBuf::from),
                password_fd: fd,
            };
            source.is_read_by_a_person(is_terminal)
        };
        assert!(is_read(None, None, true));
        assert!(!is_read(None, None, false));
        assert!(!is_read(Some("file"), None, true) && !is_read(None, Some(3), true));
    }

    /// Gives what a person types piece by piece.
    struct Typing<'a>(Vec<&'a [u8]>);

    impl Read for Typing<'_> {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let piece = self.0.remove(0);
            into[..piece.len()].copy_from_slice(piece);
            Ok(piece.len())
        }
    }

    #[test]
    fn line_from_the_terminal_ends_where_the_person_ends_it() {
        let line = |pieces: &[&[u8]]| {
            let line = typed_line(&mut Typing(pieces.to_vec())).unwrap();
            line.map(|line| line.to_string())
        };
        assert_eq!(line(&[b" yes \r\n"]).as_deref(), Some("yes"));
        assert_eq!(
            line(&[b"ABCD", b" EFGH\n", b"more\n"]).as_deref(),
            Some("ABCD EFGH")
        );
        assert_eq!(line(&[b"one\ntwo\n"]).as_deref(), Some("one"));
        // Enter, and the end of the input.
        assert_eq!(line(&[b"\n"]).as_deref(), Some(""));
        assert_eq!(line(&[]), None);
        assert_eq!(line(&[b"yes"]).as_deref(), Some("yes"));
        // Longer than any answer.
        let long = [b'a'; MAX_LEN];
        assert_eq!(line(&[&long, b"b\n"]).unwrap().len(), MAX_LEN);
        assert!(typed_line(&mut Typing(vec![b"\xff\n"])).is_err());
    }

    #[test]
    fn password_is_the_first_line_without_its_end() {
        let line = first_line(&b"secret words\r\nmore"[..]).unwrap();
        assert_eq!(*line, "secret words");
        assert!(first_line(&b"\n"[..]).is_err());
    }
}
