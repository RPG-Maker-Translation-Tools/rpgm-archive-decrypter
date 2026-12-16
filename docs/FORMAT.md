# The RGSSAD archive format

A self-contained description of the encrypted archives used by RPG Maker XP (`.rgssad`), VX (`.rgss2a`) and VX Ace
(`.rgss3a`): the byte layout, the cipher, and how to decode and encode them. It is written so the format can be
implemented in any language without reading this crate's source.

The format is not a compression format and not strong encryption. It is a fixed XOR obfuscation whose key stream depends
only on the archive's structure, never on the plaintext.

Everything here was cross-checked against this crate, its golden test vectors (section 9) and the two real archives in
`tests/`, using a separate implementation written only from this document.
The [Rust reference implementation](../tests/common/reference.rs) runs in the differential tests.

## Contents

1. [Conventions](#1-conventions)
2. [Overview](#2-overview)
3. [The cipher primitives](#3-the-cipher-primitives)
4. [XP/VX archives (engine byte 1)](#4-xpvx-archives-engine-byte-1)
5. [VX Ace archives (engine byte 3)](#5-vx-ace-archives-engine-byte-3)
6. [Validation: what a decoder must reject](#6-validation-what-a-decoder-must-reject)
7. [Paths](#7-paths)
8. [Mathematical notes and optimizations](#8-mathematical-notes-and-optimizations)
9. [Worked example and test vectors](#9-worked-example-and-test-vectors)
10. [Pitfalls checklist](#10-pitfalls-checklist)
11. [Appendix A. Implementation pseudocode](#appendix-a-implementation-pseudocode)

---

## 1. Conventions

- The engine identifier is one byte. All other numeric fields are **unsigned 32-bit, little-endian** ("u32").
- All arithmetic on keys is modulo 2^32 (wrapping `u32` arithmetic). `⊕` is bitwise XOR.
- `LE(x)` is the 4 bytes of `x`, least significant first. `LE(x)[i]` is byte `i` (0..3) of that.
- `A[i..j]` is bytes `i` up to but excluding `j`. Offsets are counted in bytes from the first byte of the file.
- Positions and sums of sizes can exceed 32 bits before they are checked, so compute them in 64 bits (or check for
  overflow). Every field read from the file is untrusted.

An archive is an ordered list of **entries**; each entry is a pair `(path, data)` of byte strings.

## 2. Overview

Every archive starts with an 8-byte header:

| Bytes | Content                                                             |
| ----- | ------------------------------------------------------------------- |
| 0..7  | ASCII `RGSSAD` followed by a zero byte: `52 47 53 53 41 44 00`      |
| 7     | Engine byte: `1` = XP or VX, `3` = VX Ace. Anything else is invalid |

The engine byte selects one of two layouts. They share the same content cipher (section 3.3) and differ in how the
metadata is arranged and keyed.

| Engine byte | Extensions          | Layout                                                | Metadata keying                      |
| ----------- | ------------------- | ----------------------------------------------------- | ------------------------------------ |
| 1           | `.rgssad` `.rgss2a` | Stream: `[path size][path][data size][data]` repeated | One running key, stepped as it goes  |
| 3           | `.rgss3a`           | Table of entry records, then all contents             | One constant key for the whole table |

To decode, first require eight bytes, then check bytes `0..7` against the magic, then dispatch on byte 7 to section 4.3
or 5.2. The extension can select an engine for encoding. Match `rgssad` and `rgss2a` to engine 1 and `rgss3a` to
engine 3, ignoring ASCII case.

## 3. The cipher primitives

### 3.1 Key step (XP/VX and content)

```
step(k) = 7·k + 3   (mod 2^32)
```

This is a linear congruential generator. It is used for the XP/VX metadata key and for the content key stream in both
engines.

### 3.2 VX Ace table key

VX Ace reads a 32-bit **seed** `s` from bytes 8..12 and derives a constant **table key**:

```
K = 9·s + 3   (mod 2^32)
```

`K` is constant throughout the archive. The default encoder uses `s = 0`, so `K = 3`. Decoders accept any u32 seed.

### 3.3 Content keystream (both engines)

The content of one entry is XORed with a keystream derived from a starting key `k0`. The data is cut into 4-byte
words. Word `j` (bytes `4j..4j+4`) is XORed with `LE(kj)`, where `kj = step^j(k0)` (`step` applied `j` times).
A final partial word of `r` bytes (`r` = 1..3) is XORed with the first `r` bytes of `LE(kj)` for its `j`.

As a formula, for byte index `n` (0-based) in the content:

```
plain[n] = cipher[n] ⊕ LE( step^⌊n/4⌋(k0) )[ n mod 4 ]
```

See [content XOR pseudocode](#a1-content-xor).

Notes:

- The keystream restarts from the entry's own starting key for every entry. It is not carried over from the previous
  entry's content.
- The key does not depend on the data, so decrypting and encrypting are the same operation.
- A zero-length entry has no keystream; its starting key is irrelevant.
- The starting key `k0` is defined per engine: section 4 (it is the running key at that point) and section 5 (a field
  of the entry record).

## 4. XP/VX archives (engine byte 1)

### 4.1 Layout

After the 8-byte header, the rest of the file is a back-to-back sequence of entries with no count, no table and no
terminator. The sequence ends exactly at the end of the file.

```
offset 0   : "RGSSAD\0" 0x01                  (8 bytes)
offset 8   : entry 0, entry 1, ... entry n-1  (until end of file)

entry := path_size   u32   encrypted with the running key
         path        path_size bytes, each encrypted with the running key
         data_size   u32   encrypted with the running key
         data        data_size bytes, content cipher with k0 = running key at this point
```

An archive with only the 8-byte header and no entries is valid and has zero entries.

### 4.2 The running key

A single key `key` is threaded through the whole stream. It starts at the constant:

```
key = 0xDEADCAFE
```

For each entry, in order:

1. `path_size = u32_at(pos) ⊕ key`; then `key = step(key)`.
2. For each path byte `b`, in order: `plain_b = b ⊕ (key & 0xFF)` (the **low byte** of the key); then `key = step(key)`.
   So the path consumes exactly `path_size` key steps, one per byte.
3. `data_size = u32_at(pos) ⊕ key`; then `key = step(key)`.
4. The content's starting key is `k0 = key` (the value after step 3). Decrypt the data with `xor_content(k0, data)`.
   **The running key is not advanced by the content.** The next entry's `path_size` is decrypted with the same `key`
   value that `k0` held.

Point 4 is the one that is easy to get wrong: content uses a _copy_ of the key; the stream key skips over it.

Total on-disk size of an entry: `4 + path_size + 4 + data_size`.

### 4.3 Decode

After validating the header, read the first entry at byte 8. Decode each entry as described in section 4.2,
checking every field and region against the file length before reading it. Return the entries in file order.

See [XP/VX decoding pseudocode](#a2-xpvx-decoding).

If bytes remain after an entry, start the next one. A failed bounds check means truncation. A failed entry-count
check means `TooManyEntries`.

### 4.4 Encode

Check the entry count and total encoded size under section 6. Write the header with engine byte 1, then each
entry in input order. XOR each path and data size with the full running key and each path byte with its low
byte, following the key steps in section 4.2. Encrypt the payload with the entry's starting key.

See [XP/VX encoding pseudocode](#a3-xpvx-encoding).

Total size: `8 + Σ (8 + |path| + |data|)`.

Because the cipher is deterministic and carries no per-entry randomness, re-encoding the decoded entries of an XP/VX
archive reproduces the original file byte for byte (verified on `tests/Game.rgss2a`).

## 5. VX Ace archives (engine byte 3)

### 5.1 Layout

```
offset 0        : "RGSSAD\0" 0x03                              (8 bytes)
offset 8        : seed s                                       (u32, NOT encrypted)
offset 12       : entry record 0, entry record 1, ...          (the table)
table end       : terminator                                   (u32 which decrypts to 0)
after that      : optional padding, then file contents         (located by the records' offsets)

entry record := offset      u32   ⊕ K    absolute file offset of this entry's content
                data_size   u32   ⊕ K
                entry_key   u32   ⊕ K    starting key k0 of this entry's content cipher
                path_size   u32   ⊕ K
                path        path_size bytes, byte i XORed with LE(K)[i mod 4]
```

Each record is `16 + path_size` bytes. All four numeric fields are stored as `value ⊕ K`; `K = 9·s + 3` (section 3.2).
The seed itself is stored in the clear.

**Path cipher.** Path byte `i` (0-based within the path) is XORed with `LE(K)[i mod 4]`. The key is constant, so this is
a repeating 4-byte mask, not a stepping key stream.

**Table end.** At each record boundary, read the first four bytes. If `u32_at(file, pos) ⊕ K == 0`, those bytes are
the terminator. Stop before reading any other record fields. `table_end` is the terminator's starting offset and
`table_end + 4` is the earliest allowed content offset. RPG Maker pads the terminator to 16 bytes. The canonical
encoder writes `LE(K)` followed by twelve literal zero bytes. The decoder accepts a four-byte terminator and uses
the record offsets to find the contents.

**Content.** Entry content is `data_size` bytes at the absolute file offset `offset`, decrypted with
`xor_content(entry_key, ·)`. Contents are normally stored back to back in table order, starting right after the
terminator's 16 bytes, but the format itself locates them only by the records' `offset` fields (see section 6 for the
stricter rule this crate applies).

`entry_key` is arbitrary in real archives (RPG Maker picks one per entry). This crate's encoder uses `entry_key = K`,
which it stores as the field value `K ⊕ K = 0`.

### 5.2 Decode

After validating the header, read the seed at byte 8 and derive the table key. Read the records from byte 12
until the four-byte terminator. Validate the content ranges under section 6 before decrypting each payload
with its own entry key. Return the entries in table order.

See [VX Ace decoding pseudocode](#a4-vx-ace-decoding).

For bounds errors, report the field or region offsets specified in section 6.

### 5.3 Encode

Check the entry count and total encoded size under section 6. The first payload offset is
`28 + Σ (16 + |path|)`. Each later offset is the previous offset plus the previous payload size.

Write the header with engine byte 3, the seed, and the encrypted records in input order. Use the table key
as each entry key. Write the 16-byte terminator, then the encrypted payloads in the same order.

See [VX Ace encoding pseudocode](#a5-vx-ace-encoding).

Total size: `28 + Σ (16 + |path| + |data|)`. The 28 is the 8-byte header, the 4-byte seed, and the 16-byte terminator record.

Any u32 seed and entry keys are valid. With the same seed and entries, this encoder produces identical bytes.
Re-encoding a game archive preserves its paths and contents. Its bytes can differ because the game chooses its own
per-entry keys and can use a different layout.

## 6. Validation: what a decoder must reject

The Rust in-memory decoder reports these errors for untrusted files:

| Condition                                                               | This crate's error     |
| ----------------------------------------------------------------------- | ---------------------- |
| File shorter than 8 bytes, or any field/region extends past end of file | `Truncated { offset }` |
| First 7 bytes are not `RGSSAD\0`                                        | `InvalidHeader`        |
| Engine byte is not `1` or `3`                                           | `InvalidEngine`        |
| VX Ace: contents start inside the table, overlap, or are out of order  | `Corrupt { offset }`   |
| More than 1 048 576 (2^20) entries                                      | `TooManyEntries`       |

When the file length is known, check `pos + count <= len(file)` in 64-bit arithmetic before allocating or reading a
region of `count` bytes. Treat arithmetic overflow as a failed check. When the length is unknown, validate that the
region exists by reading it in [bounded chunks](#83-streaming). A zero-length region is valid at exactly EOF.
An offset past EOF is invalid even when the declared size is zero. For XP/VX, reaching EOF between entries
completes the archive. Any bytes left over must begin a complete entry.

For parity with this crate, set `MAX_ENTRIES = 1 << 20` for **both encoding and decoding**. Count only real entries.
The XP/VX decoder checks the limit after detecting that bytes remain. The VX Ace decoder checks it after reading a
nonzero offset. Encoders also reject sizes or offsets that exceed u32 and total output sizes above `2^32 - 1` bytes.
The entry limit is library policy. Other implementations can choose their own resource limits.

Error offsets are 64-bit absolute byte positions. For the Rust in-memory decoder, use the start of the missing
field or region. In particular, use 0 for a short archive header, 8 for a short VX Ace seed, the record start for
a missing VX Ace offset or terminator, and `record_pos + 12` when the offset is present but the fixed record is
incomplete. A short VX Ace path reports `record_pos + 16`. A short payload reports its start offset. Streaming
decoders can report different offsets and deliver earlier entries before a later error.

### The VX Ace content-order rule (library policy)

Each payload must start after the four-byte terminator. This crate also requires disjoint payloads in table order
so it can decrypt them in place and return independent slices. The in-memory decoder validates the entire
table, including its terminator, before reporting content range errors in table order.

The in-memory decoder checks the first content offset against `table_end + 4`. For each later entry, its
offset must be at least the end of the previous payload. A violation reports `Corrupt` at that entry's record
offset. If the payload end exceeds EOF, report `Truncated` at the payload's start.

See [VX Ace content range pseudocode](#a6-vx-ace-content-range-checks).

An empty entry ends at its own offset, so the next entry can start at the same position. Gaps between
payloads and bytes after the last payload are ignored. A decoder that supports shared or reordered payloads must
still check every range against `table_end + 4` and EOF. Decrypt each such payload into separate storage.

## 7. Paths

- A path is a raw byte string with **no encoding guaranteed**: the bytes are whatever code page the archive was written
  with, for example Shift JIS for a Japanese game. Decode with the right charset before using it as text.
- RPG Maker uses `\` as the separator (`Data\Actors.rvdata2`, `Graphics\Tilesets\Tileset1.png`). The extraction rules
  also treat `/` as a separator.
- The path is written back byte for byte by an encoder; there is no length limit besides the `u32` size and the total
  archive size.
- The path length field counts **bytes**, not characters.

**Security.** Entry paths come from the file and are attacker-controlled. Before writing an entry to disk:

1. Decode to Unicode first. In Shift JIS the byte `0x5C` (`\`) can be the second byte of a two-byte character, so
   splitting the raw bytes on `\` can cut a character in half and put names in the wrong folder.
2. Split on `\` and `/`, and reject the whole entry if any component is empty, is `.` or `..`, contains `<>"|?*:` or a
   control character U+0000 through U+001F, ends in a period or space, or is a Windows device name: `CON`, `PRN`,
   `AUX`, `NUL`, `CONIN$`,
   `CONOUT$`, `COM1`-`COM9`, `LPT1`-`LPT9`, or `COM¹`-`COM³`/`LPT¹`-`LPT³` with superscript digits, with or without an
   extension. Compare the portion before the first period using ASCII case folding and ignoring its trailing spaces,
   so `nul .txt` is the NUL device too. This also rejects absolute and drive-letter paths. Apply these checks on
   every platform.

Apply this check when mapping an entry to a filesystem path. Archive parsing and encoding preserve the raw path
bytes. This crate exposes the syntax check for UTF-8 paths as `ArchiveEntry::path_components`. Decode legacy
names to UTF-8 before calling it. The caller handles filesystem links, path length limits, and collisions.

## 8. Mathematical notes and optimizations

None of this is needed for a correct implementation; it matters for speed, streaming, and random access.

### 8.1 `step` is affine

`step(k) = 7k + 3` is an affine map over the ring Z/2^32. Composing it with itself gives a closed form:

```
step^n(k) = 7^n · k + (7^n − 1)/2        (mod 2^32)
```

(`(7^n − 1)/2 = 3·(1 + 7 + … + 7^(n−1))` is an integer, and equals `step^n(0)`.) To avoid dividing in modular
arithmetic, track the pair `(a, b)` meaning `x ↦ a·x + b` and compose by:

```
(a1, b1) then (a2, b2)  =  (a2·a1,  a2·b1 + b2)
```

Exponentiation by squaring on this pair gives `step^n` in O(log n) multiplications. Consequences:

- **Random access.** The key for word `j` of a content is `step^j(k0)`, so you can start decrypting at any word
  boundary of a large file without decrypting what precedes it.
- **Jumping a path.** XP/VX's key after a path of length `L` is `step^L(key)`; no per-byte loop is needed if you only
  want to skip over a path (you still need the bytes to decrypt them).

### 8.2 Breaking the dependency chain

`k_{j+1} = 7·k_j + 3` is a serial chain. To process eight words at once, use the keys for words 0 through 7
as eight independent lanes. Advance each lane by eight steps after processing a block. Section 8.1 gives the
affine jump `step^8`, with both coefficients evaluated modulo 2^32.

This crate uses 32-byte blocks. Advance by one step for each remaining whole word and use the next key's
low bytes for a final partial word.

See [eight-word block pseudocode](#a7-eight-word-content-blocks).

### 8.3 Streaming

Both engines can be read without loading the whole file:

- **XP/VX**: read each entry header and then decrypt or skip exactly `data_size` bytes. Carry the metadata key
  unchanged into the next header. For random access, index `(path, data_offset, data_size, k0)` while scanning.
- **VX Ace**: a forward-only decoder reads the complete table and then visits contents in table order. A seekable
  decoder can read one record, seek to the payload, then seek back to the next record. This uses less metadata
  memory and may deliver entries before finding an error in a later record.

A reader that returns content in pieces of arbitrary length must remember where it is inside the current 4-byte word.
Track `phase` (0..3, bytes of the current word already consumed) and the key of the current word. A piece first
finishes the current word with `LE(key)[phase..]`, then processes whole words (stepping the key after each), then a
final partial word, whose consumed length becomes the new `phase`. Step the key exactly once per completed word.
After seeking to byte `n` within an entry, initialize the key to `step^floor(n/4)(k0)` and the phase to `n mod 4`.

For writing, the VX Ace table can be written before any content is read, since every `offset` follows from the sizes
(section 5.3). XP/VX is already purely sequential.

**Bounded reads.** A path length, payload length, or VX Ace gap comes from the archive and can be several gigabytes
even when the stream ends a few bytes later. Choose a maximum read size independent of the archive, such as
8,192 bytes in this crate. For every read, request at most the smaller of that limit and the bytes left in the
region. Count the bytes actually returned and continue after a short positive read. EOF before a required region
is complete is truncation.

On a forward-only stream, discard gap bytes through the same bounded buffer. If the API returns a complete path
or payload, grow its storage as chunks arrive. Avoid allocating the declared length up front when the available
length is unknown.

**Unread payloads.** Keep the number of unread bytes for the current entry until it reaches zero. In XP/VX,
advancing to the next entry must consume or skip that remainder before reading the next path size. This also applies
when the caller reads part of a payload and stops. Discard only the unread bytes and carry the XP/VX metadata key
unchanged.

A seek can succeed beyond EOF. To skip by seeking, first check the target against the actual archive length.
When the length is unknown, consume the skipped bytes with bounded reads. Report truncation if EOF arrives before
the skip is complete.

**Empty VX Ace payloads.** Reach or validate the declared start offset before returning empty content. On a
forward-only stream, discard any gap up to that offset even when the entry size is zero. If EOF arrives before the
offset, report truncation. If EOF is exactly at the offset, the empty entry is valid. All three Rust decoders
(in-memory, forward-only, and seekable) enforce this check.

See [streaming regression cases](#95-streaming-regression-cases) for examples of advancing and skipping.

To test the read bound, feed the 12-byte XP/VX archive `52 47 53 53 41 44 00 01 f0 ca ad 5e` to a forward-only
reader that records request sizes and can return short reads. The path length decodes to `0x8000000e`
(2,147,483,662 bytes). Expect `Truncated { offset: 12 }`, with every read request within the chosen bound.

On blocking streams that permit short writes, repeat writes until all bytes have been transferred. A write that
accepts zero bytes for a nonempty buffer is a write failure.

## 9. Worked example and test vectors

Entries (used by `tests/test.rs`):

| #   | `path` (bytes)   | `data`       |
| --- | ---------------- | ------------ |
| 0   | `Graphics/a.png` | `0123456789` |
| 1   | `Data/b.rvdata2` | empty        |
| 2   | `c`              | `xyz`        |

### 9.1 XP/VX

Full archive, 74 bytes. Decode the hex ignoring whitespace.

```hex
5247535341440001f0caaddeb2c49c9eedcfeead3af733becbe1a7264f398e3f
18a2015210cf4eebb00e2a91711749cfea04e3ec23323cfa8474edb4a89b7ff2
9c4116356a0a8f059e32
```

Derivation of entry 0 (all values in hex):

| Step                                | Key before | Computation                         | Result on disk              |
| ----------------------------------- | ---------- | ----------------------------------- | --------------------------- |
| path_size = 14 (`0e`)               | `deadcafe` | `0e ⊕ deadcafe = deadcaf0`          | `f0 ca ad de`               |
| (key steps)                         |            | `step(deadcafe)`                    | key = `16c08cf5`            |
| path byte 0 = `G` (`47`)            | `16c08cf5` | `47 ⊕ f5 = b2` (low byte `f5`)      | `b2`                        |
| …13 more path bytes, one step each  |            |                                     | key = `394f26ad` afterwards |
| data_size = 10 (`0a`)               | `394f26ad` | `0a ⊕ 394f26ad = 394f26a7`          | `a7 26 4f 39`               |
| (key steps)                         |            | `step(394f26ad)`                    | key = `912a0ebe` = `k0`     |
| data word 0 = `"0123"` (`30313233`) | `912a0ebe` | bytes `30 31 32 33` ⊕ `be 0e 2a 91` | `8e 3f 18 a2`               |

Entry 1 then starts with the _same_ key `912a0ebe` (content did not advance it): `0e ⊕ 912a0ebe = 912a0eb0`, stored
`b0 0e 2a 91`, which is exactly what follows entry 0's 10 content bytes in the dump above.

### 9.2 VX Ace

Full archive, 118 bytes. Decode the hex ignoring whitespace. Each line contains one complete region of the archive,
in the order shown in the table.

```hex
5247535341440003
00000000
6a00000009000000000000000d000000447261706b6963732c612e706d67
7000000003000000000000000d000000476174612c622e72756461746232
7000000000000000000000000200000060
03000000000000000000000000000000
333132332c3536379339
7b797a
```

| Range      | Bytes | Region                           |
| ---------- | ----: | -------------------------------- |
| 0..8       |     8 | Magic and engine byte            |
| 8..12      |     4 | Seed 0, giving table key 3       |
| 12..42     |    30 | Record 0, including its path     |
| 42..72     |    30 | Record 1, including its path     |
| 72..89     |    17 | Record 2, including its path     |
| 89..105    |    16 | Terminator and twelve pad bytes  |
| 105..115   |    10 | Content 0                        |
| 115..118   |     3 | Content 2                        |

Content 1 has size zero and contributes no bytes. Its offset is 115, the same as content 2.

Decoding record 0 with `K = 3`, `kb = 03 00 00 00`:

- `offset = 0x6a ⊕ 3 = 0x69 = 105` (= 28 + (16+14) + (16+14) + (16+1)), `data_size = 9 ⊕ 3 = 10`,
  `entry_key = 0 ⊕ 3 = 3`, `path_size = 0x0d ⊕ 3 = 14`.
- Path byte 0: `0x44 ⊕ 03 = 0x47 = 'G'`; byte 1: `0x72 ⊕ 00 = 'r'`; byte 4: `0x6b ⊕ 03 = 0x68 = 'h'` (mask repeats every 4).
- Content 0 starts at 105 with `k0 = 3`: word 0 key `LE(3) = 03 00 00 00` turns `"0123"` into `33 31 32 33`; word 1 key
  `step(3) = 24 = 0x18` turns `"4567"` into `2c 35 36 37`; word 2 key `step(24) = 171 = 0xab` turns `"89"` into
  `93 39`.
- Record 1 has offset `0x70 ⊕ 3 = 115 = 105 + 10`, size 0. Record 2 has the same offset 115 (record 1 is empty) and
  size `0 ⊕ 3 = 3`.
- Content 2 (`"xyz"`, `k0 = 3`): `78 ⊕ 03 = 7b`, `79`, `7a`.

### 9.3 VX Ace with a custom key and a four-byte terminator

This 38-byte archive decodes to one entry with path `x` and data `ABCDE`. It uses seed 1, table key 12 and the
entry key `0x01020304`. The one-byte path ends at offset 29, the terminator occupies bytes 29..33, and the
payload starts at offset 33.

```hex
5247535341440003
01000000
2d00000009000000080302010d00000074
0c000000
454141455a
```

### 9.4 Real archives

`tests/Game.rgss2a` (XP/VX) and `tests/Game.rgss3a` (VX Ace) each hold 17 entries beginning `Data\Actors.rvdata` /
`Data\Actors.rvdata2`. Decrypted `.rvdata*` files begin with the Ruby Marshal header `04 08`, which is a quick sanity
check that your key handling is right.

### 9.5 Streaming regression cases

- **XP/VX partial read.** Use the archive in [section 9.1](#91-xpvx). Read the first three payload bytes (`012`),
  then advance. Skip the seven unread bytes and return `Data/b.rvdata2` with an empty payload.
- **XP/VX truncated skip.** Keep only the first 39 bytes of that archive. The first payload starts at offset 30
  and is missing its last byte. Skip the first payload without reading any of it. Expect truncation when
  advancing, including on a seekable stream. Rust reports `Truncated { offset: 30 }`.
- **VX Ace empty entry past EOF.** In the 118-byte archive in [section 9.2](#92-vx-ace), replace bytes `72..76`
  with `81 00 00 00` and bytes `76..80` with `03 00 00 00`. The final entry now has offset 130 and size zero.
  Expect `Truncated { offset: 130 }` in the in-memory, forward-only, and seekable readers. Using `75 00 00 00` for the
  offset field places the empty entry at EOF (118) and is valid.

## 10. Pitfalls checklist

- **XP/VX: the running key does not advance across content.** Content uses a copy starting at the key after
  `data_size`.
- **XP/VX: paths use the key's low byte and step once per byte**, while sizes use the full 32-bit key and step once per
  field.
- **VX Ace: the table key is `9s + 3`, not the stored seed.** The seed is the only unencrypted field in the table.
- **VX Ace: `entry_key` is a decrypted field**, i.e. the stored value `⊕ K`, and is the starting key `k0` of that
  entry's content cipher.
- **VX Ace: path mask is `LE(K)[i mod 4]` and does not step.** Content, by contrast, steps once per 4-byte word.
- **Content keys step per word, not per byte**, and a trailing partial word uses the low bytes of the next key.
- **Offsets in VX Ace are absolute** from the start of the file, not relative to the end of the table.
- **The VX Ace terminator is 4 bytes you must check and 12 you may ignore**, but contents still begin at the offsets
  the records say.
- **All sizes and offsets are `u32`**: a written archive must be smaller than 2^32 bytes. Compute positions in 64 bits
  when reading.
- **Paths are not text.** Do not split on `\` before decoding Shift JIS, and never trust `..`, drive letters, or
  absolute paths in an extracted name.

## Appendix A. Implementation pseudocode

The decoder routines assume the archive header has passed the checks in [section 2](#2-overview).

- Pseudocode uses `u32` for wrapping keys and `u64` for positions. `u32_at(file, pos)` reads four little-endian
  bytes at `pos`. `range(n)` visits indices 0 through `n - 1`, with zero iterations when `n = 0`.
- A failed `require` ends the operation. Section 6 defines the error categories and the crate's entry limit.

### A.1 Content XOR

```
function xor_content(k0: u32, bytes: byte[]) -> byte[]:
    out = mutable copy of bytes
    key = k0
    for w in range(0, len(out), 4):          // 0, 4, 8, ... below len(out)
        kb = LE(key)
        for i in range(min(4, len(out) - w)):
            out[w + i] ^= kb[i]
        key = step(key)
    return out
```

### A.2 XP/VX decoding

```
function decode_older(file: byte[]) -> list of (path, data):
    key = 0xDEADCAFE
    pos = 8                                  // u64
    entries = []
    while pos != len(file):
        require len(entries) < MAX_ENTRIES
        require pos + 4 <= len(file)
        path_size = u32_at(file, pos) ⊕ key ; key = step(key); pos += 4

        require pos + path_size <= len(file)
        path = mutable copy of file[pos .. pos + path_size]
        for i in range(path_size):
            path[i] ^= (key & 0xFF) ; key = step(key)
        pos += path_size

        require pos + 4 <= len(file)
        data_size = u32_at(file, pos) ⊕ key ; key = step(key) ; pos += 4

        require pos + data_size <= len(file)
        data = xor_content(key, file[pos .. pos + data_size])
        pos += data_size

        entries.append((path, data))
    return entries
```

### A.3 XP/VX encoding

```
function encode_older(entries) -> byte[]:
    validate entry count and encoded size (section 6)
    out = "RGSSAD\0" ++ [0x01]
    key = 0xDEADCAFE
    for (path, data) in entries:
        out ++= LE( len(path) ⊕ key ) ; key = step(key)
        for b in path:
            out ++= [ b ⊕ (key & 0xFF) ] ; key = step(key)
        out ++= LE( len(data) ⊕ key ) ; key = step(key)
        out ++= xor_content(key, data)
    return out
```

### A.4 VX Ace decoding

```
function decode_vxace(file: byte[]) -> list of (path, data):
    require len(file) >= 12
    s = u32_at(file, 8)
    K = 9·s + 3                               // u32 wrapping
    kb = LE(K)

    // Pass 1: walk the table.
    pos = 12                                  // u64
    records = []
    loop:
        require pos + 4 <= len(file)
        offset = u32_at(file, pos) ⊕ K
        if offset == 0: break                       // four-byte terminator
        require len(records) < MAX_ENTRIES
        require pos + 16 <= len(file)
        data_size = u32_at(file, pos +  4) ⊕ K
        entry_key = u32_at(file, pos +  8) ⊕ K
        path_size = u32_at(file, pos + 12) ⊕ K
        require pos + 16 + path_size <= len(file)
        path = mutable copy of file[pos + 16 .. pos + 16 + path_size]
        for i in range(path_size):
            path[i] ^= kb[i mod 4]
        records.append((pos, path, offset, data_size, entry_key))
        pos += 16 + path_size
    table_end = pos
    validate content ranges (section 6)

    // Pass 2: decrypt each validated range.
    entries = []
    for (record_pos, path, offset, data_size, entry_key) in records:
        data = xor_content(entry_key, file[offset .. offset + data_size])
        entries.append((path, data))
    return entries
```

### A.5 VX Ace encoding

```
function encode_vxace(entries, s: u32 = 0) -> byte[]:
    validate entry count and encoded size (section 6)
    K = 9·s + 3 ; kb = LE(K)                 // u32 wrapping
    out = "RGSSAD\0" ++ [0x03] ++ LE(s)

    offset = 28 + Σ (16 + |path_i|)           // 8 header + 4 seed + table + 16 terminator = 28 + table
    for (path, data) in entries:
        out ++= LE(offset ⊕ K)
        out ++= LE(|data| ⊕ K)
        out ++= LE(K ⊕ K)                     // entry_key = K, stored as 0
        out ++= LE(|path| ⊕ K)
        for i, b in enumerate(path):
            out ++= [ b ⊕ kb[i mod 4] ]
        offset += |data|

    out ++= LE(K) ++ [0] * 12                 // terminator: decrypts to offset 0, then padding

    for (path, data) in entries:
        out ++= xor_content(K, data)          // entry_key = K for every entry
    return out
```

### A.6 VX Ace content range checks

```
min_offset = table_end + 4
for (record_pos, path, offset, data_size, entry_key) in records:
    require offset >= min_offset            // else Corrupt at record_pos
    require offset + data_size <= len(file) // else Truncated at offset
    min_offset = offset + data_size
```

### A.7 Eight-word content blocks

```
lane[0] = k0 ;  lane[i] = step(lane[i−1])           // keys of words 0..7
each block of 8 words: word[i] ^= lane[i]
then lane[i] = 7^8·lane[i] + (7^8 − 1)/2            // advance every lane by 8 words
```
