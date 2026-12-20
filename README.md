# rpgm-archive-decrypter

**BLAZINGLY** 🔥 fast and tiny library for decrypting and encrypting RPG Maker XP/VX/VXAce `.rgssad`/`.rgss2a`/`.rgss3a` archives, written in Rust 🦀🦀🦀.

A Rust rewrite of uuksu's [RPGMakerDecrypter](https://github.com/uuksu/RPGMakerDecrypter) that also implements encryption and supports `no_std`.

If you just want to use it on a game, use:

- [Command line interface](./cli/README.md)
- [RPGMDec GUI](https://github.com/RPG-Maker-Translation-Tools/rpgmdec) - quick and small GUI tool to encrypt or decrypt archives.
- [RPGMTranslate GUI](https://github.com/RPG-Maker-Translation-Tools/rpgmtranslate-qt) - full-blown RPG Maker translation tool.

Ports:

- [C API](capi/README.md) ([C17 example](capi/README.md#usage)).
- [WASM](wasm/README.md) ([browser and Node.js examples](wasm/README.md#usage)).
- [Python](python/README.md) ([Python 3.10 example](python/README.md#usage)).

## Releases

Download the Windows or Linux bundle from [Releases](https://github.com/rpg-maker-translation-tools/rpgm-archive-decrypter/releases).

## Installation

Requires Rust 1.85 or newer.

```bash
cargo add rpgmad-lib
```

### Features

| Feature | Gives you |
| --- | --- |
| _(none)_ | In-place, buffer and streaming decryption and encryption on caller-owned storage. `no_std`, no allocator. |
| `alloc` | `decrypt_alloc`, `decrypt_seek_alloc` and `encrypt_to_vec`. |
| `std` _(default)_ | `alloc` plus `std::io` streams. |

## Usage

### Repack the first entry

```rust,no_run
use rpgmad_lib::{decrypt_in_place, encrypt_to_vec, Engine};

let mut bytes = std::fs::read("Game.rgss3a").unwrap();
let first = decrypt_in_place(&mut bytes).unwrap().next().expect("empty archive");
assert!(first.path_components().is_some(), "unsafe entry path");

let packed = encrypt_to_vec([first], Engine::Vxace).unwrap();
std::fs::write("selection.rgss3a", packed).unwrap();
```

### Examples and tests

- [Examples guide](./examples/README.md)
- [Test guide](./tests/README.md)

### Paths

Entry paths are raw bytes in whatever encoding the game used, often Shift JIS in Japanese games. Decode a name before splitting it, because a Shift JIS character can contain the same byte as a backslash.

`path_components` rejects names Windows can't store, on every platform, including device names such as `NUL`. Extracting into an existing directory also requires handling filesystem links.

### Streaming

`decrypt_seek` only needs space for the longest path. A forward-only VX Ace reader retains the entry table. The visitor can stop reading a payload early and the decoder skips the rest. A later failure can leave partial output.

The stream functions keep their buffers on the stack, so size small thread stacks accordingly: `decrypt` needs over 8 KiB, `decrypt_seek` over 16 KiB, and `encrypt` over 8 KiB without `std` or 32 KiB with it. Your callbacks' own use comes on top.

## Support

[Me](https://github.com/savannstm), the maintainer of this project, is a poor college student from Eastern Europe.

If you could, please consider supporting us through:

- [Boosty](https://boosty.to/mcdeimos) (has lower fees)
- [Ko-fi](https://ko-fi.com/savannstm)

Even if you don't, we will still continue working on the project anyways.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
