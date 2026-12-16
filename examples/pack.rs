use rpgmad_lib::{Engine, EntrySource, encrypt, io};
use std::{env, fs, fs::File, path::PathBuf};

struct Tile {
    source: PathBuf,
    size: usize,
}

impl EntrySource for Tile {
    fn path(&self) -> &[u8] {
        b"Graphics\\Tilesets\\Tileset1.png"
    }

    fn size(&self) -> usize {
        self.size
    }

    fn open(&self) -> io::Result<impl io::Read> {
        File::open(&self.source)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [source, output] = args.as_slice() else {
        return Err("usage: pack Tileset1.png Tileset.rgss3a".into());
    };

    let tile = Tile {
        size: usize::try_from(fs::metadata(source)?.len())?,
        source: source.clone(),
    };
    encrypt([&tile], Engine::Vxace, &mut File::create_new(output)?)?;
    Ok(())
}
