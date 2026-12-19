# rpgmard-wasm

WebAssembly bindings for [`rpgmad-lib`](..).

## Installation

For browsers, extract `rpgmard-web-wasm32-unknown-unknown.tar.gz` from [Releases](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter/releases/latest) into `wasm/pkg/`. To build either target from the repository root, use [wasm-pack](https://github.com/wasm-bindgen/wasm-pack).

```sh
wasm-pack build wasm --release --target web
wasm-pack build wasm --release --target nodejs --out-dir pkg-node
```

Serve the web build over HTTP and await its default initializer once before calling the API. The Node.js build initializes on import.

The runtime must support WebAssembly SIMD and reference types.

## Usage

- [Browser](examples/index.html) - Choose an entry and save it as a new VX Ace archive. Run `python -m http.server --bind 127.0.0.1 --directory wasm` and open [the example](http://127.0.0.1:8000/examples/).
- [Node.js](examples/basic.mjs) - Repack the first entry of a nonempty archive. Run `node wasm/examples/basic.mjs Game.rgss3a selection.rgss3a`.

See the [examples](examples/README.md) and [tests](tests/README.md) for commands and required inputs.

### Read and extract entries

`decryptArchive` returns entries with byte paths. Check `isSafeEntryPath` before extracting. `encryptArchive(entries, engine)` consumes the supplied entries and returns a new byte array. Invalid archives throw an error.

### Pack files

Choose the destination `Engine` (for example, `Engine.Vxace`) before passing entries to `encryptArchive`. See [packing a file](examples/pack.mjs). Validate names before [extracting to disk](examples/extract.mjs).

### Stream an archive

Use synchronous callbacks with `encryptArchiveStream` and `decryptArchiveStream`. For seekable input, `decryptArchiveSeek` can skip unread payloads. See [writing and reading a stream](examples/stream.mjs).

The API is documented on its declarations in the generated `rpgmard_wasm.d.ts`.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
