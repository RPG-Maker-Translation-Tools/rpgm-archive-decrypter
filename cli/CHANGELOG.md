## 8.1.0 [Unreleased]

## 8.0.0

- Fixed case-insensitive file name matching for names ending in the Greek `Σ`.
- Fixed a failure to read the archive during decryption being reported as a write failure.
- Fixed an empty name in `--decrypt-files`, such as a trailing colon, failing the run after extraction. It is now rejected up front.
- Fixed decrypting a game folder named like an archive.
- Fixed decryption silently losing files on Windows. Entry names ending in a dot or a space are now skipped with a warning, and entries named like devices, such as `NUL` or `CON`, are extracted as files.
- Fixed `--decrypt-files` extracting only the first of several entries whose names differ in case.
- Changed decryption to skip an entry whose name matches an earlier entry, ignoring case, with a warning, instead of overwriting the earlier one.
- Changed existing files to be kept unless `--overwrite` (or `--force`) is given. Decryption skips them, and encryption refuses to replace an existing archive instead of asking at a prompt.
- Changed decryption to skip an entry that fails while being written, removing its partial file, instead of stopping the run.
- Changed encryption to reject file names that decryption or Windows would refuse, including names differing only in case, instead of storing them.
- Fixed one entry that can't be written, such as an unusable file name or a file where a folder is needed, stopping the whole extraction. Such entries are now skipped with a warning.
- Changed decryption to exit with an error when it skips entries.
- Fixed errors printing control characters from archive entry names to the terminal.
- Sped up extracting large files.
- Fixed a failure to read a file during encryption being reported as a write failure.
- Fixed the elapsed time including the wait at the overwrite prompt.
- Fixed broken links in the third-party license notice.
- Sped up extracting many small files.
- Fixed `--additional-encrypt-dirs` accepting `.`, `..` or `Data/..`, which packed the whole game folder or files outside it. These are now errors, as are absolute paths.
- Fixed decryption destroying the archive when it holds an entry that would overwrite it. Such an entry is now skipped, and the run exits with an error.
- Changed a missing `--additional-encrypt-dirs` folder to be an error instead of being left out of the archive.
- Changed `--decrypt-files` to exit with an error when a requested file is not extracted.
- Errors about files and folders now name the path, including a file that fails to be read during encryption.
- Fixed a failed run leaving an empty output folder behind.
- Changed encryption to write straight to the output file. A failed write removes the partial archive. Exceeding the format's limits leaves an existing archive untouched.
- Fixed decryption writing hidden NTFS streams for entry names containing `:`. Such entries are now skipped, and the run exits with an error.
- Fixed encryption silently renaming files whose names don't survive `--encoding`, such as `¥` in Shift JIS. It is now an error.
- Fixed a folder named like an archive being picked as the archive.
- Fixed repeated encryption over an existing archive being slow with many files.
- Help text now fits the terminal width.
- Release binaries are no longer compressed with UPX, which some antivirus programs flag.
- Removed the `mimalloc` feature. The system allocator is used.
- Fixed folders spelled differently, such as `graphics/pictures` on Windows, storing files twice.
- Fixed an old archive being packed into the new one when its path is spelled differently.
- Fixed `--decrypt-files` ignoring case for English letters only.

## 7.0.0

- Encrypting now includes files reached through symbolic links instead of silently skipping them.
- Decrypting and encrypting large archives now uses much less memory.
- Archives with uppercase extensions such as `.RGSS3A` are now recognized.
- Only `.rgssad`, `.rgss2a` and `.rgss3a` files are treated as archives. Other names that start with `rgss` are no longer picked.
- `--decrypt-files` now ignores case, so `data/actors.rvdata2` finds `Data/Actors.rvdata2`.
- Fixed a failed encryption replacing an existing archive with a truncated one.
- Changed declining the overwrite prompt to exit with an error instead of succeeding silently.
- Fixed a crash when `--additional-encrypt-dirs` is given a folder outside the game folder. It now reports an error.
- Fixed files being stored twice in an archive when a folder is listed more than once.
- Fixed an existing archive being packed into the new one when encrypting a folder that contains it.
- Empty names in `--additional-encrypt-dirs`, such as a trailing comma, are now rejected instead of packing the whole game folder.
- A run that finds no archive no longer creates the output folder.

### From rpgmad-lib v7.0.0

- **Breaking:** `Decrypter` is removed. Use `decrypt` to read an archive and `encrypt` or `encrypt_to_vec` to write one.
- **Breaking:** `Engine::VXAce` is now `Engine::Vxace`, and `Engine.VXAce` is now `Engine.Vxace` in JavaScript. Rename it in your code.
- **Breaking:** The C `rpgmard_encrypt` and `rpgmard_encrypted_buffer_size` functions no longer take a scratch buffer, and the decrypter size and alignment functions are removed.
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
- Archives with more than 1,048,576 entries are now rejected with an error.
