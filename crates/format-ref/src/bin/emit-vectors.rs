//! Writes the test vectors: `emit-vectors vectors/v1 vectors/next`. Without the
//! second directory it leaves out what the storage does not use yet.

use std::{collections::BTreeMap, env, fs, io, path::Path, process::ExitCode};

use clatra_format_ref::vectors::{generate, generate_next};

fn write_all(dir: &Path, files: BTreeMap<&str, String>) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    for (file, text) in files {
        fs::write(dir.join(file), text)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let sets = match &args[..] {
        [v1] => vec![(v1, generate())],
        [v1, next] => vec![(v1, generate()), (next, generate_next())],
        _ => {
            eprintln!("usage: emit-vectors <directory> [<directory for the next form>]");
            return ExitCode::from(2);
        }
    };
    for (dir, files) in sets {
        if let Err(e) = write_all(Path::new(dir), files) {
            eprintln!("{}: {e}", Path::new(dir).display());
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
