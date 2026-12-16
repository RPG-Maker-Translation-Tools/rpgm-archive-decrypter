use rpgmad_lib::{ArchiveEntry, decrypt_alloc};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufReader},
    path::PathBuf,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [source, output] = args.as_slice() else {
        return Err("usage: extract Game.rgss3a new-directory".into());
    };

    let mut archive = BufReader::new(File::open(source)?);
    // Choose the archive's encoding. Use SHIFT_JIS for archives that store Japanese names in Shift JIS.
    let encoding = encoding_rs::UTF_8;
    // Run from a directory that only you can write to. An existing extraction directory is refused.
    fs::create_dir(output)?;
    let output = output.canonicalize()?;

    decrypt_alloc(&mut archive, |name, _size, contents| -> io::Result<()> {
        let Some(path) = encoding.decode_without_bom_handling_and_without_replacement(name) else {
            eprintln!("Skipping entry: name does not match the selected encoding");
            return Ok(());
        };
        let utf8_entry = ArchiveEntry {
            path: path.as_bytes(),
            data: &[],
        };
        let Some(components) = utf8_entry.path_components() else {
            eprintln!("Skipping entry: invalid archive path");
            return Ok(());
        };

        let mut target = output.clone();
        for part in components {
            target.push(std::str::from_utf8(part).map_err(io::Error::other)?);
        }
        let result = target
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| OpenOptions::new().write(true).create_new(true).open(&target))
            .and_then(|mut file| io::copy(contents, &mut file));
        match result {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                eprintln!("Skipping {}: {error}", target.display());
                Ok(())
            }
            other => other.map(drop),
        }
    })?;
    Ok(())
}
