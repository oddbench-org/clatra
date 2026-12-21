//! Passwords and recovery keys. They are never command line arguments: those
//! are seen by other users of the machine and kept in shell histories.

use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, IsTerminal, Read, Write},
    path::PathBuf,
};

use clap::Args;
use clatra_core::types::Secret;
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::failure::Failure;

const RECOVERY_CHECK: &str = "clatra/v1/recovery-check";
/// Longer than any real password, so that a wrong file is not read whole.
const MAX_LEN: u64 = 4096;

/// Where a password comes from if not from the terminal.
#[derive(Args, Clone, Default)]
pub struct Source {
    /// Read the password from the first line of this file.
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

    /// The password. At the terminal it is asked twice if `confirm`.
    pub fn password(&self, prompt: &str, confirm: bool) -> Result<Zeroizing<String>, Failure> {
        if let Some(path) = &self.password_file {
            return first_line(File::open(path)?);
        }
        if let Some(fd) = self.password_fd {
            if fd == 0 {
                return Err(Failure::new(
                    "the standard input carries file data: give the password on another descriptor",
                ));
            }
            return first_line(open_fd(fd)?);
        }
        if !io::stderr().is_terminal() {
            return Err(Failure::new(
                "no terminal to ask for the password: give --password-file or --password-fd",
            ));
        }
        loop {
            let first = Zeroizing::new(rpassword::prompt_password(format!("{prompt}: "))?);
            if !confirm {
                return Ok(first);
            }
            let again = Zeroizing::new(rpassword::prompt_password("Once more: ")?);
            if *first == *again {
                return Ok(first);
            }
            eprintln!("They differ; try again.");
        }
    }

    /// A recovery key, from the same place as a password would come.
    pub fn recovery_key(&self) -> Result<Secret<32>, Failure> {
        let text = self.password("Recovery key", false)?;
        parse_recovery(&text).ok_or_else(|| Failure::new("this is not a recovery key"))
    }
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

/// One byte at a time: a buffer would take what follows, and keep a copy.
#[expect(clippy::unbuffered_bytes, reason = "a buffer would read past the line")]
fn first_line(from: impl Read) -> Result<Zeroizing<String>, Failure> {
    let mut bytes = Zeroizing::new(Vec::new());
    for byte in from.take(MAX_LEN).bytes() {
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

/// Asks the human at the terminal, with echo. `None` without a terminal.
pub fn ask(question: &str) -> Result<Option<String>, Failure> {
    let Some((mut input, mut output)) = terminal() else {
        return Ok(None);
    };
    write!(output, "{question} ")?;
    output.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(Some(answer.trim().to_owned()))
}

/// Writes to the terminal itself, not to an output that may be a file.
/// Returns whether there was a terminal.
pub fn tell(text: &str) -> Result<bool, Failure> {
    let Some((_, mut output)) = terminal() else {
        return Ok(false);
    };
    output.write_all(text.as_bytes())?;
    output.flush()?;
    Ok(true)
}

#[cfg(unix)]
fn terminal() -> Option<(BufReader<File>, File)> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()?;
    Some((BufReader::new(tty.try_clone().ok()?), tty))
}

#[cfg(windows)]
fn terminal() -> Option<(BufReader<File>, File)> {
    let input = OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .ok()?;
    let output = OpenOptions::new().write(true).open("CONOUT$").ok()?;
    Some((BufReader::new(input), output))
}

#[cfg(not(any(unix, windows)))]
fn terminal() -> Option<(BufReader<File>, File)> {
    None
}

/// The recovery key as people write it down: base32 of the key and a check
/// group, in groups of four.
pub fn format_recovery(key: &Secret<32>) -> Zeroizing<String> {
    let mut text = Zeroizing::new(BASE32_NOPAD.encode(key.expose()));
    text.push_str(&check_group(key));
    let groups = text
        .as_bytes()
        .chunks(4)
        .map(|g| std::str::from_utf8(g).expect("ASCII"));
    Zeroizing::new(groups.collect::<Vec<_>>().join(" "))
}

/// Spaces, dashes and case do not matter.
pub fn parse_recovery(text: &str) -> Option<Secret<32>> {
    let clean: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );
    if clean.len() != 56 {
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
    }

    #[test]
    fn password_is_the_first_line_without_its_end() {
        let line = first_line(&b"secret words\r\nmore"[..]).unwrap();
        assert_eq!(*line, "secret words");
        assert!(first_line(&b"\n"[..]).is_err());
    }
}
