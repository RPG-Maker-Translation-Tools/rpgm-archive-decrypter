# rpgmard-capi

C bindings for [`rpgmad-lib`](..).

## Installation

Download the `std` or `nostd` archive for your platform (`rpgmard-<std|nostd>-<target>.tar.gz`) from [Releases](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter/releases/latest), or install from the repository root with [cargo-c](https://github.com/lu-zero/cargo-c).

```sh
cargo cinstall --release -p rpgmard-capi --prefix=/usr/local
```

## Usage

[`basic.c`](examples/basic.c) - Read the first entry from a nonempty archive and pack it into a new VX Ace archive.

From `capi/` with the installed library on the search path, compile and run the C17 application.

```sh
cc -std=c17 examples/basic.c $(pkg-config --cflags --libs rpgmard) -o basic
./basic Game.rgss3a selection.rgss3a
```

See the [examples](examples/README.md) and [tests](tests/README.md) for commands and required inputs.

### Read and extract entries

Initialize the reader with `rpgmard_decrypter_init`. `rpgmard_decrypter_start` validates the mutable archive and returns a status. Check for `RPGMARD_STATUS_OK` before iterating. Entries from `rpgmard_decrypter_next_entry` borrow the buffer. Check `rpgmard_entry_path_is_safe` before extracting.

### Pack files

Choose the destination engine and size the output with `rpgmard_encrypted_buffer_size` before calling `rpgmard_encrypt`. Reject sizes of zero or `SIZE_MAX` before allocating. A streaming writer can send the archive directly to disk. See [packing a file](examples/pack.c). Validate names before [extracting to disk](examples/extract.c).

### Stream an archive

Write with `rpgmard_encrypt_stream`. Use `rpgmard_decrypt_stream` for forward-only input or `rpgmard_decrypt_seek` to skip unread payloads by seeking. See [writing and reading a stream](examples/stream.c).

These functions keep their buffers on the stack: `rpgmard_decrypt_stream` needs over 8 KiB, `rpgmard_decrypt_seek` over 16 KiB, and `rpgmard_encrypt_stream` over 8 KiB without `std` or 32 KiB with it. Your callbacks' own use comes on top.

### Runtime callbacks

Build with `cargo build --release --no-default-features -p rpgmard-capi`. The library uses caller-provided buffers and needs no allocator.

With `std`, `rpgmard_set_panic_handler` does nothing. Without `std`, pass a `void host_panic(void)` callback (`RpgmardPanicFn`) or `NULL` to restore the default. Synchronize handler changes with all library calls and other handler changes. Handlers must remain valid for the life of the process and never return, unwind or reenter the library. The default calls `abort()` on hosted targets and spins on bare metal (`target_os = "none"`).

The API is documented on its declarations in the `rpgmard/rpgmard.h` header.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
