//! Writes the test vectors: `emit-vectors vectors/v1`.

use std::{collections::BTreeMap, env, fs, io, path::Path, process::ExitCode};

use clatra_format_ref::vectors::generate;

fn write_all(dir: &Path, files: BTreeMap<&str, String>) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    for (file, text) in files {
        fs::write(dir.join(file), text)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [dir] = &args[..] else {
        eprintln!("usage: emit-vectors <directory>");
        return ExitCode::from(2);
    };
    let dir = Path::new(dir);
    if let Err(e) = write_all(dir, generate()) {
        eprintln!("{}: {e}", dir.display());
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
