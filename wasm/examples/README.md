# WebAssembly examples

One per Rust example. Run from the repository root. Build the Node.js package once before running a `.mjs` example.

```sh
wasm-pack build wasm --release --target nodejs --out-dir pkg-node
```

## [`basic.mjs`](basic.mjs)

Repack the first entry of a nonempty archive.

```sh
node wasm/examples/basic.mjs Game.rgss3a selection.rgss3a
```

## [`extract.mjs`](extract.mjs)

Extract into a new directory, skipping unsafe and undecodable names.

```sh
node wasm/examples/extract.mjs Game.rgss3a extracted
```

## [`pack.mjs`](pack.mjs)

Pack a file from disk through a read callback.

```sh
node wasm/examples/pack.mjs Tileset1.png Tileset.rgss3a
```

## [`stream.mjs`](stream.mjs)

Write an archive, then read it forward-only and with seeking.

```sh
node wasm/examples/stream.mjs new.rgss3a
```

## [`index.html`](index.html)

Choose an entry in the browser and save it as a new VX Ace archive. Open <http://127.0.0.1:8000/examples/> after:

```sh
wasm-pack build wasm --release --target web
python -m http.server --bind 127.0.0.1 --directory wasm
```
