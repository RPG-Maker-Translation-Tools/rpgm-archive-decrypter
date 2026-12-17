## 9.0.0 [Unreleased]

### Changed

- With `std`, `encrypt` now writes in 32 KiB chunks instead of 8 KiB, which packs archives faster. This applies to the C, Python and WASM bindings too.
- `DecodeError` and `EncodeError` no longer return the error they display as their `source()`, so error chains don't repeat it.
- `EncryptError::ChangedEntries` is now returned only when a payload or the total size doesn't match. Entries that are reordered or swapped between passes are no longer detected.
- A VX Ace archive with several faults now reports the first one found.
- `decrypt_seek` and `decrypt_seek_alloc` now skip unread payloads by seeking instead of reading them.
- Python: `decrypt_in_place` now returns a `list` of entries instead of an `Entries` iterator, and `Entries` is removed. `encrypt_to_bytes` and `encrypt_into` no longer copy `bytes` entries.

### Removed

- Removed `encrypt_seek`. Use `encrypt` instead.
- Removed the `serde` feature and dependency. Use the errors' `Display` output to serialize them.

### Fixed

- C: `rpgmard_encrypt` and `rpgmard_encrypted_buffer_size` now reject an entry with a null `path` or `data` and a non-zero length, and `rpgmard_encrypt` an `out_buffer_len` above `isize::MAX`, instead of crashing.
- A cut-off archive now reports `Truncated` at the start of the payload, also when the entry visitor was reading it.
- `encrypt` now returns `ChangedEntries` when entry sizes change between passes over a VX Ace archive.
- `decrypt_seek` and `decrypt_seek_alloc` no longer re-read the VX Ace entry table for every entry.
- `decrypt_seek` and `decrypt_seek_alloc` now reject VX Ace payloads starting inside the four-byte table terminator before invoking the entry visitor.

### C API

- Callers must synchronize panic handler changes with library use.
- `rpgmard_set_panic_handler` now accepts `NULL` to reset the panic handler to the default behavior.
- The streaming payload reader now reads straight into your buffer, up to 64 KiB per call.
- Removed seek-specific encryption. Use `rpgmard_encrypt_stream` with `RpgmardWriter` instead.

### WASM

- Re-exported `decrypt_archive_seek` from `rpgmard-wasm`.
- Inputs are no longer protected against overridden typed-array properties. Stream read callbacks must return a `Uint8Array` from the same realm.
- Removed seek-specific encryption. Use `encryptArchiveStream` instead.

### Python

- `Payload.read` now caps per-read allocations to 64 KiB.
- `Payload.read` now accepts `None` (matching `io.RawIOBase`).
- `encrypt` no longer copies every entry's data before writing.
- `encrypted_buffer_size` no longer copies entry payloads.
- `encrypt_to_bytes` and `encrypt_into` no longer copy `bytes` payloads, and `encrypt_to_bytes` builds the returned `bytes` directly.
- Removed seek-specific encryption. Use `encrypt` without `seekable` instead.
- Removed `read_exact` and `write_all` helpers.
- `encrypted_buffer_size` and `ArchiveEntry.size` now count bytes, not items, of a `memoryview` with wider items.
- `encrypt` now closes streams returned by `EntrySource.open`.
- `DecodeError` now sets `kind = "Archive"` when wrapping an `ExtractError`.

### CLI

- `rpgmad decrypt` now reuses a single 64 KiB buffer across entries.
- `rpgmad` no longer handles links: `encrypt` leaves out linked files and folders inside the packed folders.
- `rpgmad encrypt` now fails when listed folders spelled in different case reach the same file, e.g. `graphics/pictures` beside `Graphics`.
- `rpgmad encrypt` now reports errors writing the last block of an archive.
- `rpgmad` now keeps the existing file when replacing it with `--overwrite` fails.
- `rpgmad decrypt` now reports a missing requested file by the name you typed.

## 8.1.0

- Added `rpgmard_set_panic_handler`. The `no_std` C API no longer hardcodes CPU traps on panic; without a handler, it aborts on hosted targets and spins on bare metal.
- The `no_std` C API no longer requires `abort` on bare-metal targets.
- Raised the minimum Rust version to 1.85.
- Added Python bindings.
- `decrypt_seek` and `decrypt_seek_alloc` now refuse a VX Ace entry that ends past the end of the stream with `ExtractError::Truncated`, like the other decoders. Before, an empty entry there was accepted.

## 8.0.0

### Breaking

- `decrypt` and `encrypt` now read and write forward-only streams via `io::Read` and `io::Write`, including on `core`-only (`no_std`) targets. Rename existing buffer calls to `decrypt_in_place` and `encrypt_to_slice` (`encrypt_to_slice` also returns the written `&mut [u8]` prefix).
- Removed `decrypt_from_reader`, `encrypt_to_writer`, `StreamArchive`, `EntryReader`, `StreamExtractError`, and `StreamEncryptError`. Use `decrypt` / `decrypt_alloc` and `encrypt` with `Payload`, `Record`, `DecodeError`, `EncodeError`, and `io` instead.
- `EntrySource` now uses `io::Read` and `io::Result` instead of `std::io` so it works without `std`, and `encrypt_to_vec` now requires `I::IntoIter: Clone` on the entry iterator.

### Added

- Added the `io` module (`Read`, `Write`, `Error`, `ErrorKind`, `Result`, `read_exact`, `write_all`) for blocking byte streams on both `std` and `no_std` targets.
- Added `decrypt_alloc` (behind `alloc`), which manages path and VX Ace `Record` workspace storage for the caller.
- Added `encrypt_uninit` and `encrypt_with_key` for encrypting into `MaybeUninit<u8>` buffers (and with an explicit VX Ace table seed), plus `archive_size` to compute an archive's byte size from `(path_len, data_len)` pairs.
- Added `EncryptError::ChangedEntries` for when entry metadata or payload lengths change between passes.
- Releases attach prebuilt C libraries (shared and static, `-O2 -g`) for Linux x86_64 and Windows x86_64 MSVC, with the header, and the WASM package.
- Clarified the archive format specification and added a VX Ace test vector with a custom entry key and a four-byte terminator.

### C

- Added C streaming support via synchronous callbacks: `rpgmard_encrypt_stream`, `rpgmard_decrypt_stream`, `RpgmardReader`, `RpgmardWriter`, `RpgmardStreamEntry`, `RpgmardRecord`, and `RpgmardStatus` variants `IoError`, `WorkspaceTooSmall`, and `ChangedEntries` (with messages in `rpgmard_status_message`).
- `rpgmard_entry_path_is_safe` in C now returns `false` when `path` is null, and `rpgmard_engine_from_extension` returns `0` when `extension` is null.

### WASM

- Added WebAssembly streaming support via synchronous callbacks: `encryptArchiveStream`, `decryptArchiveStream`, `StreamEntry`, and the TypeScript callback types `ArchiveRead`, `ArchiveWrite`, and `ArchiveVisit`.
- `decryptArchive` and `encryptArchive` in JavaScript now stream directly to and from `Uint8Array`s without copying the whole archive through WebAssembly linear memory.

## 7.0.0

- **Breaking:** `Decrypter` is removed. Use `decrypt` to read an archive and `encrypt` or `encrypt_to_vec` to write one.
- **Breaking:** `Engine::VXAce` is now `Engine::Vxace`, and `Engine.VXAce` is now `Engine.Vxace` in JavaScript. Rename it in your code.
- **Breaking:** The C `rpgmard_encrypt` and `rpgmard_encrypted_buffer_size` functions no longer take a scratch buffer, and the decrypter size and alignment functions are removed.
- **Breaking:** The C `rpgmard_archive_entry_size` and `rpgmard_archive_entry_align` functions and the `RPGMARD_STATUS_SCRATCH_TOO_SMALL` status are removed.
- **Breaking:** `ExtractError` and `EncryptError` are now `non_exhaustive`, and `Truncated` and `Corrupt` carry a byte offset. Update matches on them.
- Added streaming decryption and encryption for Rust, so archives can be read and written without loading them fully into memory.
- Added `encrypt_to_vec`, which returns a finished archive without sizing a buffer by hand.
- Added a way to get an engine from a file extension such as `.rgss3a`.
- Added checks for archive paths that would escape the output folder, such as `..` components or absolute paths.
- Added an `alloc` feature so `no_std` projects can use `encrypt_to_vec`.
- Added `rpgmard_status_message` to C, which describes any status code.
- Added `rpgmard_decrypter_entries_left` to C, which reports how many entries remain.
- Fixed `encryptArchive` in JavaScript returning a zero-filled buffer for archives over 4 GiB. It now throws.
- Sped up decrypting and encrypting archives.
- Archives with more than 1,048,576 entries are now rejected with an error, both when reading and when writing (`EncryptError::TooManyEntries` and `RPGMARD_STATUS_TOO_MANY_ENTRIES`).
- `encryptArchive` in JavaScript consumes the `ArchiveEntry` objects you pass it. Create new ones for each call.
- `encryptArchive` in JavaScript reserves its output up front and reads each entry in chunks, so large archives use less memory.
- The minimum supported Rust version is now 1.81, up from 1.77.
