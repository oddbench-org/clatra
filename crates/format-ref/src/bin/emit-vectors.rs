//! Writes the test vectors: `emit-vectors <directory>`.

use std::{env, fs, io, path::Path, process::ExitCode};

fn write_all(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    for (file, text) in clatra_format_ref::vectors::generate() {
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
    match write_all(Path::new(dir)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}: {e}", Path::new(dir).display());
            ExitCode::FAILURE
        }
    }
}
