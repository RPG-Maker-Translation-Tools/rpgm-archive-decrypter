# Examples

Run from the repository root. Existing files and directories are not overwritten.

## [`basic.rs`](basic.rs)

Read an archive's first entry and pack it into a new VX Ace archive.

```sh
cargo run --example basic -- Game.rgss3a selection.rgss3a
```

## [`extract.rs`](extract.rs)

Extract an archive into a new directory, skipping unsafe and undecodable names.

```sh
cargo run --example extract -- Game.rgss3a extracted
```

## [`pack.rs`](pack.rs)

Pack a file from disk through `EntrySource`.

```sh
cargo run --example pack -- Tileset1.png Tileset.rgss3a
```

## [`stream.rs`](stream.rs)

Write an archive, then read it forward-only and with seeking on fixed buffers.

```sh
cargo run --example stream -- new.rgss3a
```
