//! A fingerprint as a QR code in the terminal, for a phone to read.

use clap::ValueEnum;
use clatra_core::fingerprint::{FINGERPRINT_LEN, fingerprint_link};
use qrcode::{Color, EcLevel, QrCode};

use crate::failure::Failure;

/// How the terminal shows text, which decides what a printed block is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Qr {
    /// Light text on a dark background: blocks are the light parts.
    Plain,
    /// Dark text on a light background: blocks are the dark parts.
    Invert,
}

/// Light modules around the code, which a reader needs to find it.
const QUIET: usize = 4;

/// The link in upper case: a code of letters, digits and colons only is a
/// third smaller, and the link reads the same in either case.
pub fn content(print: &[u8; FINGERPRINT_LEN]) -> String {
    fingerprint_link(print).to_ascii_uppercase()
}

/// Whether each module is dark, row by row, with the quiet zone.
fn modules(text: &str) -> Result<Vec<Vec<bool>>, Failure> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M)
        .map_err(|e| Failure::new(format!("no QR code can be made of it: {e}")))?;
    let width = code.width();
    let colors = code.to_colors();
    let side = width + 2 * QUIET;
    let mut rows = vec![vec![false; side]; side];
    for (i, color) in colors.iter().enumerate() {
        rows[QUIET + i / width][QUIET + i % width] = *color == Color::Dark;
    }
    Ok(rows)
}

/// Two rows of modules to a line of text, in half blocks, so that modules
/// come out about square. No colours are set: what a block looks like is
/// the terminal's, which is why there are two ways.
pub fn render(text: &str, qr: Qr) -> Result<String, Failure> {
    let rows = modules(text)?;
    // What is printed as a block: the light modules where text is light.
    let is_ink = |dark: bool| match qr {
        Qr::Plain => !dark,
        Qr::Invert => dark,
    };
    let mut out = String::new();
    for pair in rows.chunks(2) {
        for (column, top) in pair[0].iter().enumerate() {
            // Below the last row there is only more of the quiet zone.
            let bottom = pair.get(1).is_some_and(|row| row[column]);
            out.push(match (is_ink(*top), is_ink(bottom)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }
    Ok(out)
}

/// Prints the code for a fingerprint, with how to turn it over.
pub fn print(print: &[u8; FINGERPRINT_LEN], qr: Qr) -> Result<(), Failure> {
    println!("{}", render(&content(print), qr)?);
    let other = match qr {
        Qr::Plain => "If a phone does not read it, your terminal may be light: try --qr=invert.",
        Qr::Invert => "If a phone does not read it, your terminal may be dark: try --qr alone.",
    };
    eprintln!(
        "The code holds the link and nothing else; whoever compares it types or pastes what \
         their phone reads. Show it to them yourself: a picture of it that comes through the \
         folder proves nothing. {other}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use clatra_core::fingerprint::parse_fingerprint;

    use super::*;

    /// Reads the text back into modules, as an eye would.
    fn read(text: &str, qr: Qr) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in text.lines() {
            let halves = line.chars().map(|c| match c {
                '█' => (true, true),
                '▀' => (true, false),
                '▄' => (false, true),
                ' ' => (false, false),
                other => panic!("{other:?} in the code"),
            });
            let (top, bottom): (Vec<_>, Vec<_>) = halves.unzip();
            rows.push(top);
            rows.push(bottom);
        }
        let is_dark = |ink: &bool| match qr {
            Qr::Plain => !ink,
            Qr::Invert => *ink,
        };
        let rows = rows.iter().map(|row| row.iter().map(is_dark).collect());
        rows.collect()
    }

    #[test]
    fn what_is_printed_is_the_code_of_the_link_either_way() {
        let print = [0xa7; FINGERPRINT_LEN];
        let text = content(&print);
        assert_eq!(parse_fingerprint(&text), Ok(print));
        // No decoder is among the dependencies, so the modules are compared
        // with those of the encoder.
        let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M).unwrap();
        let width = code.width();
        // Version 3 holds 43 characters only as letters and digits: as
        // bytes they would need version 4.
        assert_eq!(width, 29);
        let colors = code.to_colors();
        for qr in [Qr::Plain, Qr::Invert] {
            let rendered = render(&text, qr).unwrap();
            let lines: Vec<_> = rendered.lines().collect();
            let side = width + 2 * QUIET;
            assert_eq!(lines.len(), side.div_ceil(2));
            assert!(lines.iter().all(|line| line.chars().count() == side));
            let seen = read(&rendered, qr);
            for (row, modules) in seen.iter().enumerate() {
                for (column, dark) in modules.iter().enumerate() {
                    let inside = (QUIET..QUIET + width).contains(&row)
                        && (QUIET..QUIET + width).contains(&column);
                    let expected =
                        inside && colors[(row - QUIET) * width + column - QUIET] == Color::Dark;
                    assert_eq!(*dark, expected, "{qr:?} at {row}, {column}");
                }
            }
        }
        // The two ways are each other's negative.
        let plain = render(&text, Qr::Plain).unwrap();
        assert_ne!(plain, render(&text, Qr::Invert).unwrap());
        assert!(plain.starts_with('█'));
    }
}
