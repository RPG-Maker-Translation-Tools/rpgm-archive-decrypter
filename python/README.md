# rpgmard

Python bindings for [`rpgmad-lib`](..), imported as `rpgmard`.

## Installation

Download the wheel for your platform (`rpgmard-<version>-cp310-abi3-<platform>.whl`) from [Releases](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter/releases/latest) and run `python -m pip install <wheel>`. Wheels support GIL-enabled CPython 3.10+ on x86-64 Windows and x86-64 Linux with glibc 2.28+ or musl 1.2+.

To install from source, you need maturin 1.16+. The Python profiles enable panic unwinding.

```sh
maturin develop -m python/Cargo.toml --profile python-dev
python -m unittest discover -s python/tests
```

## Usage

[`basic.py`](examples/basic.py) - Repack the first entry from a nonempty archive into a new VX Ace archive.

From the repository root, run `python python/examples/basic.py Game.rgss3a selection.rgss3a`.

See the [examples](examples/README.md) and [tests](tests/README.md) for commands and required inputs.

### Read and extract entries

`decrypt_in_place` mutates a `bytearray` and returns a list of entries backed by it. Check `entry.path_components()` before extracting. `encrypt` writes to a binary stream and `encrypt_to_bytes` returns bytes. Handle `ExtractError` or `EncryptError` for archive failures.

### Pack files

Pair each byte path and payload in an `ArchiveEntry` and pass the entries and destination `Engine` to `encrypt`. See [packing a file](examples/pack.py). Validate names before [extracting to disk](examples/extract.py).

### Stream an archive

Read the `Payload` inside the `decrypt` callback. Pass `seekable=True` for a reader that can skip unread payloads by seeking. See [writing and reading a stream](examples/stream.py).

The API is documented on its declarations in [`__init__.pyi`](bindings/rpgmard/__init__.pyi).

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
