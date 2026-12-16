# C API examples

With the library [installed](../README.md#installation), run these from `capi/`. See the [C17 build and run commands](../README.md#getting-started).

## [`basic.c`](basic.c)

Pack an archive's first entry into a new VX Ace archive.

```sh
cc -std=c17 examples/basic.c $(pkg-config --cflags --libs rpgmard) -o basic
./basic Game.rgss3a selection.rgss3a
```

## [`extract.c`](extract.c)

Extract into a new directory, skipping unsafe and non-UTF-8 names.

```sh
cc -std=c17 examples/extract.c $(pkg-config --cflags --libs rpgmard) -o extract
./extract Game.rgss3a extracted
```

## [`pack.c`](pack.c)

Pack a file from disk through reader callbacks.

```sh
cc -std=c17 examples/pack.c $(pkg-config --cflags --libs rpgmard) -o pack
./pack Tileset1.png Tileset.rgss3a
```

## [`stream.c`](stream.c)

Write an archive, then read it forward-only and with seeking.

```sh
cc -std=c17 examples/stream.c $(pkg-config --cflags --libs rpgmard) -o stream
./stream new.rgss3a
```
