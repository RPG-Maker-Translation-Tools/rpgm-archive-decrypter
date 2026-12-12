# rpgmard-capi

C bindings for [`rpgmad-lib`](..).

## Installation

Download the `std` or `nostd` archive for your platform (`rpgmard-<target>-<std|nostd>.tar.gz`) from [Releases](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter/releases/latest), or install from the repository root with [cargo-c](https://github.com/lu-zero/cargo-c).

```sh
cargo cinstall --release -p rpgmard-capi --prefix=/usr/local
```

## Getting started

[`basic.c`](examples/basic.c) - Read the first entry from a nonempty archive and pack it into a new VX Ace archive.

From `capi/` with the installed library on the search path, compile and run the C17 application.

```sh
cc -std=c17 examples/basic.c $(pkg-config --cflags --libs rpgmard) -o basic
./basic Game.rgss3a selection.rgss3a
```

### no_std

Build with `cargo build --release --no-default-features -p rpgmard-capi`. The library uses caller-provided buffers and needs no allocator.

Optionally call `rpgmard_set_panic_handler(host_panic)` once before any other library call. `void host_panic(void)` (`RpgmardPanicFn`) runs on every panic and must never return or unwind. Without it, panics call `abort()` on hosted targets and spin on bare metal (`target_os = "none"`), so hosted targets must provide `abort()`.

## API

Check `RpgmardStatus` against `RPGMARD_STATUS_OK`. Archive paths are byte spans. Check each path before writing to disk.

| Functions | Behavior |
| --- | --- |
| `rpgmard_engine_from_extension` | Resolve an extension to `RpgmardEngine` or zero for an unknown extension. |
| `rpgmard_status_message`, `rpgmard_entry_path_is_safe` | Get a status description or check a path for unsafe components. Filesystem links and collisions still need separate checks. |
| `rpgmard_decrypter_init`, `rpgmard_decrypter_start` | Initialize caller-owned `RpgmardDecrypter` storage and start on a writable archive. Starting again on the same decrypted bytes is invalid. |
| `rpgmard_decrypter_entries_left`, `rpgmard_decrypter_next_entry` | Count remaining entries and advance until `false`. Each `RpgmardArchiveEntry` borrows the modified input. |
| `rpgmard_encrypted_buffer_size`, `rpgmard_encrypt` | Size and fill a caller buffer from entries and an engine. The size query returns zero for invalid arguments or `SIZE_MAX` on overflow. |
| `rpgmard_encrypt_stream`, `rpgmard_decrypt_stream` | Use `RpgmardStreamEntry` readers and a `RpgmardWriter` for sequential output. On input, the visitor may use the `RpgmardReader` only during the call. Unread bytes are skipped. For sequential VX Ace input, zero-initialize one `RpgmardRecord` per entry and reserve scratch space for paths. |
| `rpgmard_encrypt_seek`, `rpgmard_decrypt_seek` | Use `RpgmardSeekWriter` or `RpgmardSeekReader` with `RpgmardSeekFrom`. Decryption needs only the longest path as scratch space. Transfer callbacks return a byte count or `SIZE_MAX` on failure. |

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
