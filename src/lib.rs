#![cfg_attr(not(feature = "std"), no_std)]
#![allow(clippy::cast_possible_truncation)]
#![cfg_attr(feature = "std", doc = include_str!("../README.md"))]

#[cfg(feature = "alloc")]
extern crate alloc;

use core::{borrow::Borrow, fmt, iter::FusedIterator};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

mod decode;
mod encode;
pub mod io;
pub use decode::{DecodeError, Payload, Record, decrypt, decrypt_seek};
#[cfg(feature = "alloc")]
pub use decode::{decrypt_alloc, decrypt_seek_alloc};
#[cfg(feature = "alloc")]
pub use encode::encrypt_to_vec;
pub use encode::{EncodeError, EntrySource, encrypt, encrypt_seek, encrypt_to_slice, encrypt_uninit, encrypt_with_key};

const ARCHIVE_HEADER: &[u8; 7] = b"RGSSAD\0";

/// A VX Ace table record without its path: content offset, content size, entry key and path size.
const VXACE_RECORD_SIZE: usize = 4 * size_of::<u32>();
/// Where the VX Ace entry table starts: after the header and the table key.
const VXACE_TABLE_START: u64 = 12;

const OLDER_DECRYPTION_KEY: u32 = 0xDEAD_CAFE;
const ENCRYPTION_KEY: u32 = 0;

/// Maximum number of entries accepted by the encoder and decoders.
const MAX_ENTRIES: usize = 1 << 20;

/// File extension of RPG Maker XP archives.
pub const XP_RGSSAD_EXT: &str = "rgssad";
/// File extension of RPG Maker VX archives.
pub const VX_RGSS2A_EXT: &str = "rgss2a";
/// File extension of RPG Maker VX Ace archives.
pub const VXACE_RGSS3A_EXT: &str = "rgss3a";

/// Archive format errors encountered during decryption.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
#[non_exhaustive]
pub enum ExtractError {
    InvalidHeader([u8; 7]),
    InvalidEngine(u8),
    Truncated { offset: u64 },
    Corrupt { offset: u64 },
    TooManyEntries,
}

impl fmt::Display for ExtractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader(header) => write!(
                formatter,
                "Invalid archive file header: {header:?}. Expected: RGSSAD␀ ([82, 71, 83, 83, 65, 68, 0])"
            ),
            Self::InvalidEngine(engine) => write!(
                formatter,
                "Invalid game engine byte: {engine}. Expected `1` for XP/VX or `3` for VX Ace."
            ),
            Self::Truncated { offset } => {
                write!(
                    formatter,
                    "Archive ends unexpectedly: what starts at byte {offset} does not fit."
                )
            }
            Self::Corrupt { offset } => write!(
                formatter,
                "Archive entries overlap or precede the entry table: the table record at byte {offset} is \
                 inconsistent."
            ),
            Self::TooManyEntries => {
                formatter.write_str("Archive has more entries than the library accepts (at most 1048576).")
            }
        }
    }
}

impl core::error::Error for ExtractError {}

/// Archive format and buffer errors encountered during encryption.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
#[non_exhaustive]
pub enum EncryptError {
    TooLarge,
    BufferTooSmall,
    TooManyEntries,
    ChangedEntries,
}

impl fmt::Display for EncryptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooLarge => "Archive is too large for the format, or there was not enough memory to build it.",
            Self::BufferTooSmall => "Archive buffer is smaller than the size `encrypted_buffer_size` returns.",
            Self::TooManyEntries => "Archive has more entries than the library accepts (at most 1048576).",
            Self::ChangedEntries => "Archive entries changed between passes.",
        })
    }
}

impl core::error::Error for EncryptError {}

/// The engine an archive is for. Its value is the engine byte in the archive header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Engine {
    /// RPG Maker XP and VX (`.rgssad`, `.rgss2a`).
    Older = 1,
    /// RPG Maker VX Ace (`.rgss3a`).
    Vxace = 3,
}

impl Engine {
    /// Whether this is the XP/VX engine.
    #[must_use]
    pub const fn is_older(self) -> bool {
        matches!(self, Self::Older)
    }

    /// Whether this is the VX Ace engine.
    #[must_use]
    pub const fn is_vx_ace(self) -> bool {
        matches!(self, Self::Vxace)
    }

    /// The engine for a file extension such as `rgss3a`, matched case-insensitively, or [`None`] if it isn't one.
    #[must_use]
    pub fn from_extension(extension: &str) -> Option<Self> {
        if extension.eq_ignore_ascii_case(XP_RGSSAD_EXT) || extension.eq_ignore_ascii_case(VX_RGSS2A_EXT) {
            Some(Self::Older)
        } else if extension.eq_ignore_ascii_case(VXACE_RGSS3A_EXT) {
            Some(Self::Vxace)
        } else {
            None
        }
    }
}

/// `XP/VX` or `VXAce`.
impl fmt::Display for Engine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Older => "XP/VX",
            Self::Vxace => "VXAce",
        })
    }
}

/// A file in an archive. `path` is raw bytes since it may not be UTF-8 (e.g. Shift JIS), so decoding is up to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveEntry<'a> {
    pub path: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> ArchiveEntry<'a> {
    /// Splits [`Self::path`] on `\` and `/` into components for joining onto an output directory.
    ///
    /// `path` must be UTF-8. Shift JIS names from Japanese games must be decoded first: the byte `\` (0x5C) can be the
    /// second half of a character, so splitting the raw bytes cuts such a name in the wrong place.
    ///
    /// Returns [`None`] for any path Windows can't store as a plain file name, on every platform, so an archive extracts
    /// the same everywhere. That is: empty, `.` or `..` components, absolute paths, components containing `<>"|?*:` or
    /// a byte from 0 to 31, components ending in a period or space, and Windows device names (`CON`, `PRN`, `AUX`, `NUL`,
    /// `CONIN$`, `CONOUT$`, `COM1`-`COM9`, `LPT1`-`LPT9`, and `COM¹`-`COM³` and `LPT¹`-`LPT³`), with or without an
    /// extension, in any case. Spaces between the name and the first period are ignored. See Microsoft's [naming a file](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file).
    /// The caller must handle filesystem links, path length limits and collisions.
    #[must_use]
    pub fn path_components(&self) -> Option<impl Iterator<Item = &'a [u8]>> {
        let is_separator = |byte: &u8| matches!(byte, b'\\' | b'/');
        let is_valid = |part: &[u8]| {
            !part.is_empty()
                && part != b"."
                && part != b".."
                && !part
                    .iter()
                    .any(|&byte| byte < b' ' || WINDOWS_FORBIDDEN_CHARACTERS.contains(&byte))
                && !part.ends_with(b".")
                && !part.ends_with(b" ")
                && !is_windows_device(part)
        };

        self.path
            .split(is_separator)
            .all(is_valid)
            .then(|| self.path.split(is_separator))
    }
}

/// Characters Windows forbids in a name, besides the separators `\` and `/` and the bytes 0 to 31.
const WINDOWS_FORBIDDEN_CHARACTERS: &[u8] = b"<>\"|?*:";

/// Device names Windows reserves in every directory, compared without case. `COM1`-`COM9` and `LPT1`-`LPT9` are matched
/// separately, and `COM¹`-`COM³` and `LPT¹`-`LPT³` are listed here as UTF-8.
const WINDOWS_DEVICE_NAMES: &[&[u8]] = &[
    b"CON",
    b"PRN",
    b"AUX",
    b"NUL",
    b"CONIN$",
    b"CONOUT$",
    b"COM\xC2\xB9",
    b"COM\xC2\xB2",
    b"COM\xC2\xB3",
    b"LPT\xC2\xB9",
    b"LPT\xC2\xB2",
    b"LPT\xC2\xB3",
];

/// Whether Windows would open `part` as a device instead of a file. Windows looks only at the part before the first
/// period, ignoring trailing spaces in it, so `NUL.txt` and `nul .txt` are both the `NUL` device.
fn is_windows_device(part: &[u8]) -> bool {
    let stem = part
        .split(|&byte| byte == b'.')
        .next()
        .unwrap_or_default()
        .trim_ascii_end();
    let is_numbered = stem.len() == 4
        && (stem[..3].eq_ignore_ascii_case(b"COM") || stem[..3].eq_ignore_ascii_case(b"LPT"))
        && matches!(stem[3], b'1'..=b'9');

    is_numbered
        || WINDOWS_DEVICE_NAMES
            .iter()
            .any(|device| stem.eq_ignore_ascii_case(device))
}

/// The engine of the archive that starts with `header`: the magic bytes and the engine byte.
fn parse_header(header: [u8; 8]) -> Result<Engine, ExtractError> {
    let [magic @ .., engine] = header;
    if magic != *ARCHIVE_HEADER {
        return Err(ExtractError::InvalidHeader(magic));
    }

    match engine {
        1 => Ok(Engine::Older),
        3 => Ok(Engine::Vxace),
        _ => Err(ExtractError::InvalidEngine(engine)),
    }
}

/// Splits the first `count` bytes off `buf`, or returns [`None`] (leaving `buf` untouched) if it's shorter.
#[allow(clippy::mut_mut)]
fn take<'a>(buf: &mut &'a mut [u8], count: usize) -> Option<&'a mut [u8]> {
    if count > buf.len() {
        return None;
    }

    let (head, tail) = core::mem::take(buf).split_at_mut(count);
    *buf = tail;
    Some(head)
}

#[allow(clippy::mut_mut)]
fn take_u32(buf: &mut &mut [u8]) -> Option<u32> {
    let bytes = take(buf, size_of::<u32>())?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

const fn step_older(key: u32) -> u32 {
    key.wrapping_mul(7).wrapping_add(3)
}

/// How many words `Cipher::xor_data` processes per block, each with its own key.
const BLOCK_WORDS: usize = 8;

/// `(multiplier, addend)` of `BLOCK_WORDS` applications of [`step_older`], which is affine:
/// `step^n(key) = 7^n * key + step^n(0)`.
const BLOCK_JUMP: (u32, u32) = older_jump(BLOCK_WORDS as u32);

const fn older_jump(mut count: u32) -> (u32, u32) {
    let (mut multiplier, mut addend) = (1u32, 0u32);
    let (mut step_multiplier, mut step_addend) = (7u32, 3u32);
    // Compose the affine steps for the set bits in the distance.
    while count != 0 {
        if count & 1 != 0 {
            multiplier = multiplier.wrapping_mul(step_multiplier);
            addend = addend.wrapping_mul(step_multiplier).wrapping_add(step_addend);
        }
        step_addend = step_addend.wrapping_mul(step_multiplier).wrapping_add(step_addend);
        step_multiplier = step_multiplier.wrapping_mul(step_multiplier);
        count >>= 1;
    }
    (multiplier, addend)
}

/// Archive bytes, read by position. The walkers below check an archive through this.
trait Fields {
    type Error: From<ExtractError>;

    /// Length of the archive in bytes.
    fn archive_len(&self) -> u64;

    /// Fails with `Truncated` at `pos` unless `count` bytes from `pos` are inside the archive.
    fn check(&self, pos: u64, count: u64) -> Result<(), Self::Error> {
        match pos.checked_add(count) {
            Some(end) if end <= self.archive_len() => Ok(()),
            _ => Err(ExtractError::Truncated { offset: pos }.into()),
        }
    }

    /// Reads encrypted bytes at `pos`.
    fn read_at(&mut self, pos: u64, buffer: &mut [u8]) -> Result<(), Self::Error>;

    fn u32_at(&mut self, pos: u64) -> Result<u32, Self::Error> {
        let mut bytes = [0; size_of::<u32>()];
        self.read_at(pos, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }
}

/// An archive in memory.
struct Memory<'a>(&'a [u8]);

impl Fields for Memory<'_> {
    type Error = ExtractError;

    fn archive_len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&mut self, pos: u64, buffer: &mut [u8]) -> Result<(), ExtractError> {
        self.check(pos, buffer.len() as u64)?;
        let pos = pos as usize;
        buffer.copy_from_slice(&self.0[pos..pos + buffer.len()]);
        Ok(())
    }
}

/// An entry as its header describes it, found by the walkers. Positions are archive offsets.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
struct Header {
    path_pos: u64,
    path_size: u32,
    data_offset: u64,
    data_size: u32,
}

/// Reads the XP/VX entry header at `pos`, where the walk's key is `key`. Returns the header and the key after it
fn older_record<F: Fields>(fields: &mut F, pos: u64, mut key: u32) -> Result<(Header, u32), F::Error> {
    let path_size = fields.u32_at(pos)? ^ key;
    key = step_older(key);
    let path_pos = pos + size_of::<u32>() as u64;
    fields.check(path_pos, u64::from(path_size))?;

    let (multiplier, addend) = older_jump(path_size);
    key = key.wrapping_mul(multiplier).wrapping_add(addend);
    let data_size_pos = path_pos + u64::from(path_size);
    let data_size = fields.u32_at(data_size_pos)? ^ key;
    key = step_older(key);
    let data_offset = data_size_pos + size_of::<u32>() as u64;
    fields.check(data_offset, u64::from(data_size))?;

    let header = Header {
        path_pos,
        path_size,
        data_offset,
        data_size,
    };
    Ok((header, key))
}

/// Walks the XP/VX entry stream from its first byte to the end of the archive, without decrypting it, so [`Entries`]
/// can't run out of bounds. `each` gets every entry in order. Returns the entry count.
fn walk_older<F: Fields>(
    fields: &mut F,
    mut each: impl FnMut(&mut F, Header) -> Result<(), F::Error>,
) -> Result<usize, F::Error> {
    let end = fields.archive_len();
    let mut key = OLDER_DECRYPTION_KEY;
    let mut pos = ARCHIVE_HEADER.len() as u64 + 1;
    let mut count = 0;

    while pos != end {
        if count == MAX_ENTRIES {
            return Err(ExtractError::TooManyEntries.into());
        }

        let (header, next_key) = older_record(fields, pos, key)?;
        pos = header.data_offset + u64::from(header.data_size);
        each(fields, header)?;
        key = next_key;
        count += 1;
    }

    Ok(count)
}

/// Reads the offset of the VX Ace table record at `pos`. It is 0 at the terminator.
fn vxace_offset<F: Fields>(fields: &mut F, pos: u64, key: u32) -> Result<u64, F::Error> {
    Ok(u64::from(fields.u32_at(pos)? ^ key))
}

/// Reads the VX Ace table record at `pos`, whose content starts at `offset`.
fn vxace_header<F: Fields>(fields: &mut F, pos: u64, key: u32, offset: u64) -> Result<Header, F::Error> {
    let mut record = [0; 3 * size_of::<u32>()];
    fields.check(pos + 12, size_of::<u32>() as u64)?;
    fields.read_at(pos + 4, &mut record)?;
    let [data_size, _entry_key, path_size] = core::array::from_fn(|index| {
        let start = index * size_of::<u32>();
        u32::from_le_bytes(record[start..start + size_of::<u32>()].try_into().unwrap()) ^ key
    });
    let path_pos = pos + VXACE_RECORD_SIZE as u64;
    fields.check(path_pos, u64::from(path_size))?;

    Ok(Header {
        path_pos,
        path_size,
        data_offset: offset,
        data_size,
    })
}

/// Walks the VX Ace entry table and checks the contents it points to, without decrypting them, so [`Entries`] can't
/// run out of bounds. Contents must follow the table in entry order, without overlap, as RPG Maker and [`encrypt`] lay
/// them out. That lets [`Entries`] hand out each region as its own `&mut` borrow. `each` gets every entry in table
/// order. Returns the table's end offset and the entry count.
// shortcut: an archive that shares or reorders entry contents is rejected as `Corrupt`; supporting one needs a
// copying or index-based iterator, add it if such archives turn up in the wild.
fn walk_vxace<F: Fields>(
    fields: &mut F,
    key: u32,
    mut each: impl FnMut(&mut F, Header) -> Result<(), F::Error>,
) -> Result<(u64, usize), F::Error> {
    let mut pos = VXACE_TABLE_START;
    let mut count = 0;
    let mut first_offset = None;
    let mut min_offset = 0;
    let mut payload_result = Ok(());
    loop {
        let offset = vxace_offset(fields, pos, key)?;
        if offset == 0 {
            break;
        }
        if count == MAX_ENTRIES {
            return Err(ExtractError::TooManyEntries.into());
        }

        let header = vxace_header(fields, pos, key, offset)?;
        let data_size = header.data_size;
        let next_pos = header.path_pos + u64::from(header.path_size);

        first_offset.get_or_insert(offset);
        // Finish checking the table before returning a payload error.
        payload_result = payload_result.and_then(|()| {
            if offset < min_offset {
                return Err(ExtractError::Corrupt { offset: pos }.into());
            }
            fields.check(offset, u64::from(data_size))?;
            min_offset = offset + u64::from(data_size);
            each(fields, header)
        });
        pos = next_pos;
        count += 1;
    }

    if first_offset.is_some_and(|offset| offset < pos + size_of::<u32>() as u64) {
        return Err(ExtractError::Corrupt {
            offset: VXACE_TABLE_START,
        }
        .into());
    }
    payload_result?;
    Ok((pos, count))
}

/// The key state and xor primitives shared by decryption and encryption.
struct Cipher {
    engine: Engine,
    key: u32,
}

impl Cipher {
    const fn new(engine: Engine) -> Self {
        Self {
            engine,
            key: OLDER_DECRYPTION_KEY,
        }
    }

    #[inline]
    const fn update_key_older(&mut self) {
        self.key = step_older(self.key);
    }

    #[inline]
    const fn update_key_vxace(&mut self) {
        self.key = self.key.wrapping_mul(9).wrapping_add(3);
    }

    #[inline]
    /// Decrypts u32 if `u32` is encrypted, encrypts u32 if `u32` is decrypted.
    const fn xor_u32_vxace(&self, u32: u32) -> u32 {
        u32 ^ self.key
    }

    #[inline]
    /// Decrypts u32 if `u32` is encrypted, encrypts u32 if `u32` is decrypted.
    const fn xor_u32_older(&mut self, u32: u32) -> u32 {
        let decrypted = u32 ^ self.key;
        self.update_key_older();
        decrypted
    }

    #[inline]
    /// Decrypts path if `path_data` is encrypted, encrypts path if `path_data` is decrypted.
    fn xor_path_vxace(&self, path_data: &mut [u8], offset: usize) {
        let key = self.key.to_le_bytes();
        for (idx, byte) in path_data.iter_mut().enumerate() {
            *byte ^= key[(offset + idx) % 4];
        }
    }

    #[inline]
    /// Decrypts path if `path_data` is encrypted, encrypts path if `path_data` is decrypted.
    fn xor_path_older(&mut self, path_data: &mut [u8]) {
        for byte in path_data {
            *byte ^= self.key as u8;
            self.update_key_older();
        }
    }

    #[inline]
    /// Decrypts data if `data` is encrypted, encrypts data if `data` is decrypted.
    ///
    /// Returns the key of the word after the last whole one, so chunks of whole words can be xor'd separately.
    fn xor_data(mut key: u32, data: &mut [u8]) -> u32 {
        // Keys are kept in independent lanes so the multiply-adds don't form one latency-bound chain.
        let mut blocks = data.chunks_exact_mut(BLOCK_WORDS * size_of::<u32>());

        if blocks.len() != 0 {
            let mut keys = [key; BLOCK_WORDS];
            for index in 1..BLOCK_WORDS {
                keys[index] = step_older(keys[index - 1]);
            }

            for block in &mut blocks {
                for (word, key) in block.chunks_exact_mut(4).zip(&keys) {
                    let xored = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) ^ key;
                    word.copy_from_slice(&xored.to_le_bytes());
                }

                for key in &mut keys {
                    *key = key.wrapping_mul(BLOCK_JUMP.0).wrapping_add(BLOCK_JUMP.1);
                }
            }

            // The first lane is the key of the first word after the blocks.
            key = keys[0];
        }

        let mut words = blocks.into_remainder().chunks_exact_mut(4);
        for word in &mut words {
            let xored = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) ^ key;
            word.copy_from_slice(&xored.to_le_bytes());
            key = step_older(key);
        }

        for (byte, key_byte) in words.into_remainder().iter_mut().zip(key.to_le_bytes()) {
            *byte ^= key_byte;
        }

        key
    }

    /// The encrypted VX Ace table record that precedes an entry's path. The entry's content key is the table key
    /// itself, so it's stored as zero.
    fn vxace_record(&self, offset: u32, data_size: u32, path_size: u32) -> [u8; VXACE_RECORD_SIZE] {
        let fields = [
            self.xor_u32_vxace(offset),
            self.xor_u32_vxace(data_size),
            0,
            self.xor_u32_vxace(path_size),
        ];
        let mut record = [0; VXACE_RECORD_SIZE];
        for (bytes, field) in record.chunks_exact_mut(size_of::<u32>()).zip(fields) {
            bytes.copy_from_slice(&field.to_le_bytes());
        }
        record
    }

    /// Ends the VX Ace table: a zero offset, padded to a whole record as RPG Maker does.
    fn vxace_terminator(&self) -> [u8; VXACE_RECORD_SIZE] {
        let mut record = [0; VXACE_RECORD_SIZE];
        record[..size_of::<u32>()].copy_from_slice(&self.key.to_le_bytes());
        record
    }
}

/// The decrypted entries of an archive, in archive order. Created by [`decrypt_in_place`].
///
/// Entries are decrypted in place, one at a time, as they are pulled out. The exact number of entries is known up front
/// ([`ExactSizeIterator::len`]).
pub struct Entries<'a> {
    cipher: Cipher,
    /// Entry table not yet consumed. For the older engines it's the whole entry stream (path, size, contents, ...).
    table: &'a mut [u8],
    /// VX Ace only: file contents not yet consumed, starting at archive offset `payload_offset`.
    payload: &'a mut [u8],
    payload_offset: usize,
    remaining: usize,
}

impl<'a> Entries<'a> {
    /// Validates `data` and points the decryption state into it.
    fn open(data: &'a mut [u8]) -> Result<Self, ExtractError> {
        let Some(&header) = data.first_chunk::<8>() else {
            return Err(ExtractError::Truncated { offset: 0 });
        };
        let engine = parse_header(header)?;

        let mut cipher = Cipher::new(engine);

        if engine.is_vx_ace() {
            let key = Memory(data).u32_at(8)?;
            cipher.key = key;
            cipher.update_key_vxace();

            let (table_end, remaining) = walk_vxace(&mut Memory(data), cipher.key, |_, _| Ok(()))?;
            let table_end = table_end as usize;

            // The table's terminating zero offset sits between the table and the contents.
            let (head, payload) = data.split_at_mut(table_end + size_of::<u32>());
            let (_, table_and_terminator) = head.split_at_mut(12);
            let (table, _) = table_and_terminator.split_at_mut(table_end - 12);

            Ok(Self {
                cipher,
                table,
                payload,
                payload_offset: table_end + size_of::<u32>(),
                remaining,
            })
        } else {
            let remaining = walk_older(&mut Memory(data), |_, _| Ok(()))?;

            Ok(Self {
                cipher,
                table: data.split_at_mut(ARCHIVE_HEADER.len() + 1).1,
                payload: &mut [],
                payload_offset: 0,
                remaining,
            })
        }
    }

    fn next_entry(&mut self) -> Option<ArchiveEntry<'a>> {
        if self.cipher.engine.is_vx_ace() {
            let mut fields = [0u32; 4];
            for field in &mut fields {
                let raw = take_u32(&mut self.table)?;
                *field = self.cipher.xor_u32_vxace(raw);
            }
            let [offset, data_size, entry_key, path_size] = fields;
            let (offset, data_size, path_size) = (offset as usize, data_size as usize, path_size as usize);

            let path = take(&mut self.table, path_size)?;
            self.cipher.xor_path_vxace(path, 0);

            take(&mut self.payload, offset.checked_sub(self.payload_offset)?)?;
            let data = take(&mut self.payload, data_size)?;
            self.payload_offset = offset + data_size;
            Cipher::xor_data(entry_key, data);

            Some(ArchiveEntry { path, data })
        } else {
            let raw = take_u32(&mut self.table)?;
            let path_size = self.cipher.xor_u32_older(raw) as usize;

            let path = take(&mut self.table, path_size)?;
            self.cipher.xor_path_older(path);

            let raw = take_u32(&mut self.table)?;
            let data_size = self.cipher.xor_u32_older(raw) as usize;
            let entry_key = self.cipher.key;

            let data = take(&mut self.table, data_size)?;
            Cipher::xor_data(entry_key, data);

            Some(ArchiveEntry { path, data })
        }
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = ArchiveEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        self.remaining -= 1;
        let entry = self.next_entry();
        // `open` walked exactly these bytes and counted the entries, so reading them again can't fail.
        debug_assert!(entry.is_some(), "validated entry could not be read");
        entry
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for Entries<'_> {}

impl FusedIterator for Entries<'_> {}

/// Validates an archive and returns its decrypted entries.
///
/// The archive is validated up front, so the returned iterator never fails. Its entries borrow `archive_data`, decrypted
/// in place as they're pulled out. Decrypting the same buffer twice yields garbage: it already holds plaintext.
///
/// # Errors
///
/// - [`ExtractError::InvalidHeader`] for invalid header.
/// - [`ExtractError::InvalidEngine`] for invalid header engine type byte.
/// - [`ExtractError::Truncated`] if the archive ends before its header or entries do, with the offset of what didn't fit.
/// - [`ExtractError::Corrupt`] if entries overlap each other or the entry table, with the offset of the table record.
/// - [`ExtractError::TooManyEntries`] if the archive holds more than 1048576 entries.
///
#[cfg_attr(feature = "std", doc = "\nSee the [disk extraction example](crate#decrypt).")]
pub fn decrypt_in_place(archive_data: &mut [u8]) -> Result<Entries<'_>, ExtractError> {
    Entries::open(archive_data)
}

/// Returns the size for the encrypted buffer of archive entries in bytes.
///
/// Use this to size the buffer for [`encrypt_to_slice`]. Returns [`usize::MAX`] if the archive exceeds
/// the format, entry count or target buffer limits.
#[must_use]
pub fn encrypted_buffer_size<'e, I>(archive_entries: I, engine: Engine) -> usize
where
    I: IntoIterator,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    archive_size(
        engine,
        archive_entries.into_iter().map(|entry| {
            let entry = entry.borrow();
            (entry.path.len(), entry.data.len())
        }),
    )
    .and_then(buffered_size)
    .unwrap_or(usize::MAX)
}

/// Size in bytes of an archive whose entries have the given `(path length, content length)` pairs.
///
/// # Errors
///
/// Returns [`EncryptError::TooManyEntries`] or [`EncryptError::TooLarge`] if the archive would exceed either limit.
pub fn archive_size(engine: Engine, lengths: impl Iterator<Item = (usize, usize)>) -> Result<u32, EncryptError> {
    // Header and engine byte, then for VX Ace: key, stop offset and the rest of the entry RPG Maker writes with it.
    // Per entry: the older engines store path and data sizes, VX Ace also an offset and a key.
    let (fixed, per_entry) = if engine.is_vx_ace() {
        (
            ARCHIVE_HEADER.len() + 1 + size_of::<u32>() + VXACE_RECORD_SIZE,
            VXACE_RECORD_SIZE,
        )
    } else {
        (ARCHIVE_HEADER.len() + 1, size_of::<u32>() * 2)
    };

    // Summed in u64, so a 32-bit target can't saturate to a value that still passes the `u32` check below.
    let size = lengths
        .enumerate()
        .try_fold(fixed as u64, |size, (index, (path_len, data_len))| {
            if index == MAX_ENTRIES {
                return Err(EncryptError::TooManyEntries);
            }

            Ok(size
                .saturating_add(per_entry as u64)
                .saturating_add(path_len as u64)
                .saturating_add(data_len as u64))
        })?;

    // Every size and offset the encoders write is at most this, so it covers all of their `as u32` casts.
    u32::try_from(size).map_err(|_| EncryptError::TooLarge)
}

fn buffered_size(size: u32) -> Result<usize, EncryptError> {
    if u64::from(size) > isize::MAX as u64 {
        return Err(EncryptError::TooLarge);
    }
    Ok(size as usize)
}

#[cfg(test)]
mod tests;
