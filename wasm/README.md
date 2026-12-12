# rpgmard-wasm

WebAssembly bindings for [`rpgmad-lib`](..).

## Installation

For browsers, extract `rpgmard-wasm.tar.gz` from [Releases](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter/releases/latest) into `wasm/pkg/`. To build either target from the repository root, use [wasm-pack](https://github.com/wasm-bindgen/wasm-pack).

```sh
wasm-pack build wasm --release --target web
wasm-pack build wasm --release --target nodejs --out-dir pkg-node
```

Serve the web build over HTTP and await its default initializer once before calling the API. The Node.js build initializes on import.

The runtime must support WebAssembly SIMD and reference types.

## Getting started

- [Browser](examples/index.html) - Choose an entry and save it as a new VX Ace archive. Run `python -m http.server --bind 127.0.0.1 --directory wasm` and open [the example](http://127.0.0.1:8000/examples/).
- [Node.js](examples/node.mjs) - Repack the first entry of a nonempty archive. Run `node wasm/examples/node.mjs Game.rgss3a selection.rgss3a`.

## API

`engineFromExtension(extension)` returns `Engine.Older` for XP/VX, `Engine.Vxace` for VX Ace or `undefined`. Check raw path bytes with `isSafeEntryPath(path)` before extraction.

- `decryptArchive(archive)` returns an array of `ArchiveEntry` objects with `path` and `data` byte arrays. `encryptArchive(entries, engine)` consumes the entries and returns a `Uint8Array`. Construct new entries with `new ArchiveEntry(path, data)`.
- `decryptArchiveStream(read, visit)` calls `visit(path, size)` for each entry. Return a write callback or `null` to skip the payload. `decryptArchiveSeek(read, seek, visit)` also supports random access.
- `encryptArchiveStream(entries, engine, write)` and `encryptArchiveSeek(entries, engine, write, seek)` consume `new StreamEntry(path, size, read)` objects and write the archive through callbacks.

Callbacks are synchronous. An `ArchiveRead` callback receives `maxBytes` and returns a `Uint8Array` or an empty array at EOF. An `ArchiveWrite` callback accepts a chunk and returns the accepted byte count. An `ArchiveSeek` callback takes an offset and origin and returns the absolute position. `ArchiveVisit` selects the output for each entry. Invalid archives and transfer failures throw exceptions.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
