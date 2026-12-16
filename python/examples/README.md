# Python examples

With the package [installed](../README.md#installation), run from the repository root.

## [`basic.py`](basic.py)

Pack an archive's first entry into a new VX Ace archive.

```sh
python python/examples/basic.py Game.rgss3a selection.rgss3a
```

## [`extract.py`](extract.py)

Extract into a new directory, skipping unsafe and undecodable names.

```sh
python python/examples/extract.py Game.rgss3a extracted
```

## [`pack.py`](pack.py)

Pack a file from disk through an `EntrySource`.

```sh
python python/examples/pack.py Tileset1.png Tileset.rgss3a
```

## [`stream.py`](stream.py)

Write an archive, then read it forward-only and with seeking.

```sh
python python/examples/stream.py new.rgss3a
```
