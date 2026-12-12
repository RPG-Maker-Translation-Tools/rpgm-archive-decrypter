# rpgm-archive-decrypter

> [!IMPORTANT] **CLI was permanently moved to a [subdirectory](cli/).**

**BLAZINGLY** 🔥 fast and tiny library for decrypting and encrypting RPG Maker XP/VX/VXAce `.rgssad`/`.rgss2a`/`.rgss3a` archives.

A Rust rewrite of uuksu's [RPGMakerDecrypter](https://github.com/uuksu/RPGMakerDecrypter) that also implements encryption and supports `no_std`.

Written in Rust 🦀🦀🦀: tiny, clean and performant.

Used in my [rpgm-archive-decrypter](cli/) CLI tool and [RPGMTranslate](https://github.com/RPG-Maker-Translation-Tools/rpgmtranslate-qt).

Ports:

- [C API](capi/README.md) ([C17 example](capi/README.md#getting-started)).
- [WASM](wasm/README.md) ([browser and Node.js examples](wasm/README.md#getting-started)).
- [Python](python/README.md) ([Python 3.10 example](python/README.md#getting-started)).

## Installation

Requires Rust 1.85 or newer.

```bash
cargo add rpgmad-lib
cargo add encoding_rs  # Decode archive paths in the extraction example.
```

For `no_std`, see [Features](#features).

## Usage

### Extract an archive into a new directory

```rust no_run
use rpgmad_lib::{decrypt_alloc, ArchiveEntry};
use std::{fs::{self, OpenOptions}, io::{self, BufReader}, path::Path};

let mut archive = BufReader::new(fs::File::open("Game.rgss3a").unwrap());
// Choose the archive's encoding. Use SHIFT_JIS for archives that store Japanese names in Shift JIS.
let encoding = encoding_rs::UTF_8;
// Run from a directory that only you can write to. Refuse to reuse an existing extraction directory.
let output_dir = Path::new("extracted");
fs::create_dir(output_dir).unwrap();
let output_dir = output_dir.canonicalize().unwrap();

decrypt_alloc(&mut archive, |name, _size, contents| -> io::Result<()> {
    let Some(path) = encoding.decode_without_bom_handling_and_without_replacement(name) else {
        eprintln!("Skipping entry: name does not match the selected encoding");
        return Ok(());
    };
    let utf8_entry = ArchiveEntry { path: path.as_bytes(), data: &[] };
    let Some(components) = utf8_entry.path_components() else {
        eprintln!("Skipping entry: invalid archive path");
        return Ok(());
    };

    let mut output_path = output_dir.to_path_buf();
    for part in components {
        output_path.push(std::str::from_utf8(part).unwrap());
    }
    let result = fs::create_dir_all(output_path.parent().unwrap())
        .and_then(|()| OpenOptions::new().write(true).create_new(true).open(&output_path))
        .and_then(|mut file| io::copy(contents, &mut file));
    if let Err(error) = result {
        if error.kind() == io::ErrorKind::AlreadyExists {
            eprintln!("Skipping {}: {error}", output_path.display());
        } else {
            return Err(error);
        }
    }
    Ok(())
}).unwrap();
```

`path_components` rejects names Windows can't store, on every platform, including device names such as `NUL`. The example also skips undecodable names and existing destination files. Other I/O errors stop extraction and can leave partial output. Extraction into an existing directory also requires handling filesystem links. Decode names before splitting because a Shift JIS character can contain the same byte as a backslash.

### Pack a tileset for VX Ace

```rust no_run
use rpgmad_lib::{encrypt, io, Engine, EntrySource};
use std::fs::File;

struct Tile { size: usize }
impl EntrySource for Tile {
    fn path(&self) -> &[u8] { b"Graphics\\Tilesets\\Tileset1.png" }
    fn size(&self) -> usize { self.size }
    fn open(&self) -> io::Result<impl io::Read> { File::open("Graphics/Tilesets/Tileset1.png") }
}

let size = std::fs::metadata("Graphics/Tilesets/Tileset1.png").unwrap().len();
let entries = [Tile { size: usize::try_from(size).unwrap() }];
let mut archive = File::create_new("Tileset.rgss3a").unwrap();
encrypt(&entries, Engine::Vxace, &mut archive).unwrap();
```

For a seekable file, `decrypt_seek_alloc` only needs space for the longest path. A forward-only VX Ace reader retains the entry table. The visitor can stop reading a payload early and the decoder will skip the rest. A later failure can leave partial output.

For other operations, see the [Rust API reference](https://docs.rs/rpgmad-lib/).

## Features

- `default` - enables `std`. Disable default features for `no_std`.
- `alloc` - enables `decrypt_alloc` and `encrypt_to_vec`. Implied by `std`.
- `serde` - enables serde serialization/deserialization for the error types.

## Support

[Me](https://github.com/savannstm), the maintainer of this project, is a poor college student from Eastern Europe.

If you could, please consider supporting us through:

- [Boosty](https://boosty.to/mcdeimos) (has lower fees)
- [Ko-fi](https://ko-fi.com/savannstm)

Even if you don't, we will still continue working on the project anyways.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
