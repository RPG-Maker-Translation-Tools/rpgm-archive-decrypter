use rpgmad_lib::{ArchiveEntry, Engine, Record, decrypt, decrypt_seek, encrypt, io};
use std::{env, fs::File};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = env::args_os().nth(1).ok_or("usage: stream new.rgss3a")?;
    let entries = [
        ArchiveEntry {
            path: b"Data\\Actors.rvdata2",
            data: b"actors",
        },
        ArchiveEntry {
            path: b"Data\\Items.rvdata2",
            data: b"items",
        },
    ];
    encrypt(entries, Engine::Vxace, &mut File::create_new(&output)?)?;

    // A forward-only reader needs room for every path and one record per entry.
    let mut paths = [0; 64];
    let mut records = [Record::default(); 2];
    decrypt(
        &mut File::open(&output)?,
        &mut paths,
        &mut records,
        |path, size, payload| {
            let mut head = [0; 5];
            io::read_exact(payload, &mut head)?;
            println!("{}: {size} bytes, starts with {head:?}", String::from_utf8_lossy(path));
            Ok::<_, io::Error>(())
        },
    )?;

    // A seekable reader needs room for the longest path only.
    decrypt_seek(&mut File::open(&output)?, &mut paths, |path, size, _| {
        println!("{}: {size} bytes, skipped", String::from_utf8_lossy(path));
        Ok::<_, io::Error>(())
    })?;
    Ok(())
}
