# rpgmard

Python bindings for [`rpgmad-lib`](..), imported as `rpgmard`.

## Installation

Download the wheel for your platform (`rpgmard-<version>-cp310-abi3-<platform>.whl`, where `<platform>` is `win_amd64` or `manylinux_2_17_x86_64.manylinux2014_x86_64`) from [Releases](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter/releases/latest) and run `python -m pip install <wheel>`. Wheels support GIL-enabled CPython 3.10+ on x86-64 Windows and x86-64 Linux with glibc 2.17+. Releases also include the source distribution (`rpgmard-<version>.tar.gz`).

To install from source, use Rust 1.85+, a native linker and maturin 1.16+ in an active virtual environment. The Python profiles enable panic unwinding. Run these commands from the repository root.

```sh
maturin develop -m python/Cargo.toml --profile python-dev
python -m unittest discover -s python/tests
```

## Getting started

[`basic.py`](examples/basic.py) - Repack the first entry from a nonempty archive into a new VX Ace archive.

From the repository root, run `python python/examples/basic.py Game.rgss3a selection.rgss3a`.

## API

`Engine.from_extension(extension)` returns `Engine.Older` for XP/VX, `Engine.Vxace` for VX Ace or `None`. `is_older()` and `is_vx_ace()` test the choice. The extension constants are `XP_RGSSAD_EXT`, `VX_RGSS2A_EXT` and `VXACE_RGSS3A_EXT`.

- `decrypt_in_place(buffer)` modifies a `bytearray` and returns an `Entries` iterator. Each `ArchiveEntry` exposes `path`, `data`, `size` and `open()`. `path_components()` returns byte components or `None` for an unsafe path.
- `encrypt_to_bytes(entries, engine, key=0)` returns bytes. `encrypt_into(entries, engine, buffer, key=0)` returns a view into caller storage. Size it with `encrypted_buffer_size(entries, engine)` or `archive_size(engine, lengths)` using path and payload length pairs.
- `decrypt(reader, visitor, seekable=False, workspace=None)` calls `visitor(path, size, payload)`. Read the `Payload` with `read` or `readinto` on the callback thread. The visitor can check `readable()` or `closed` and call `close()` early. The payload closes automatically on return. Use `Workspace(path_capacity, record_capacity)` for reusable scratch space.
- `encrypt(entries, engine, writer, seekable=False)` accepts `EntrySource` objects providing `path`, `size` and `open()`. `read_exact` and `write_all` transfer a complete buffer.

Archive operations can raise `ExtractError` or `EncryptError`. Stream operations also expose `DecodeError` and `EncodeError`. Inspect `kind` on the first three for the failure category.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
