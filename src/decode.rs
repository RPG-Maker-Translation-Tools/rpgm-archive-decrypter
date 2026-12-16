//! Visit an archive's entries from a byte stream, in storage you provide. [`decrypt`] reads
//! forward only and needs a path buffer and one [`Record`] per VX Ace entry.
//! [`decrypt_seek`] needs a seekable stream and the path buffer only. The `_alloc` variants
//! size the storage themselves.
//!
//! ```
//! use rpgmad_lib::{ArchiveEntry, Engine, Record, decrypt, encrypt_to_slice, io};
//!
//! let mut bytes = [0; 128];
//! let entry = ArchiveEntry { path: b"Data\\Items.rvdata2", data: b"items" };
//! let archive = encrypt_to_slice([entry], Engine::Vxace, &mut bytes).unwrap();
//!
//! let (mut paths, mut records) = ([0; 64], [Record::default(); 1]);
//! decrypt(&mut &archive[..], &mut paths, &mut records, |_path, size, payload| {
//!     let mut data = [0; 5];
//!     io::read_exact(payload, &mut data)?;
//!     assert_eq!((size, &data), (5, b"items"));
//!     Ok::<_, io::Error>(())
//! })
//! .unwrap();
//! ```

use super::{Cipher, ExtractError, MAX_ENTRIES, io, parse_header, step_older};
use core::fmt;

/// One workspace slot per VX Ace entry. Initialize slots with `Record::default()`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Record {
    path_len: u32,
    offset: u32,
    size: u32,
    key: u32,
}

/// The archive and its transport may fail independently of the entry visitor.
#[derive(Debug)]
pub enum DecodeError<E> {
    Archive(ExtractError),
    Io(io::Error),
    WorkspaceTooSmall,
    Visitor(E),
}
impl<E> From<ExtractError> for DecodeError<E> {
    fn from(err: ExtractError) -> Self {
        Self::Archive(err)
    }
}
impl<E> From<io::Error> for DecodeError<E> {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
impl<E: fmt::Display> fmt::Display for DecodeError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Archive(err) => err.fmt(f),
            Self::Io(err) => err.fmt(f),
            Self::WorkspaceTooSmall => f.write_str("Insufficient archive metadata workspace"),
            Self::Visitor(err) => err.fmt(f),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for DecodeError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Archive(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Visitor(err) => Some(err),
            Self::WorkspaceTooSmall => None,
        }
    }
}

enum Storage<'a, T> {
    Fixed(&'a mut [T]),
    #[cfg(feature = "alloc")]
    Growing(alloc::vec::Vec<T>),
}
impl<T: Copy + Default> Storage<'_, T> {
    fn slice(&self) -> &[T] {
        match self {
            Self::Fixed(buf) => buf,
            #[cfg(feature = "alloc")]
            Self::Growing(buf) => buf,
        }
    }
    fn region<E>(&mut self, start: usize, len: usize) -> Result<&mut [T], DecodeError<E>> {
        let end = start.checked_add(len).ok_or(DecodeError::WorkspaceTooSmall)?;
        match self {
            Self::Fixed(buf) => buf.get_mut(start..end).ok_or(DecodeError::WorkspaceTooSmall),
            #[cfg(feature = "alloc")]
            Self::Growing(buf) => {
                if end > buf.len() {
                    buf.try_reserve(end - buf.len())
                        .map_err(|_| DecodeError::WorkspaceTooSmall)?;
                    buf.resize(end, T::default());
                }
                Ok(&mut buf[start..end])
            }
        }
    }
}

impl io::ReadFailure {
    fn at<E>(self, offset: u64) -> DecodeError<E> {
        match self {
            Self::Eof => DecodeError::Archive(ExtractError::Truncated { offset }),
            Self::Io(err) => DecodeError::Io(err),
        }
    }
}

struct Buffer {
    bytes: [u8; 8192],
    head: usize,
    tail: usize,
    pos: u64,
}
impl Buffer {
    const fn new() -> Self {
        Self {
            bytes: [0; 8192],
            head: 0,
            tail: 0,
            pos: 0,
        }
    }
    const fn available(&self) -> usize {
        self.tail - self.head
    }
    fn fill_buf(&mut self, reader: &mut (impl io::Read + ?Sized)) -> io::Result<usize> {
        if self.head < self.tail {
            return Ok(self.available());
        }
        self.head = 0;
        self.tail = 0;
        let n = io::read_some(reader, &mut self.bytes)?;
        self.tail = n;
        Ok(n)
    }
    fn read_required(
        &mut self,
        reader: &mut (impl io::Read + ?Sized),
        dst: &mut [u8],
    ) -> Result<usize, io::ReadFailure> {
        if self.head < self.tail {
            let n = dst.len().min(self.available());
            dst[..n].copy_from_slice(&self.bytes[self.head..self.head + n]);
            self.head += n;
            self.pos += n as u64;
            return Ok(n);
        }
        if dst.len() >= self.bytes.len() {
            let n = io::read_required(reader, dst)?;
            self.pos += n as u64;
            return Ok(n);
        }
        self.head = 0;
        self.tail = 0;
        let filled = io::read_required(reader, &mut self.bytes)?;
        let n = dst.len().min(filled);
        dst[..n].copy_from_slice(&self.bytes[..n]);
        self.head = n;
        self.tail = filled;
        self.pos += n as u64;
        Ok(n)
    }
    fn exact<E>(
        &mut self,
        reader: &mut (impl io::Read + ?Sized),
        mut dst: &mut [u8],
        offset: u64,
    ) -> Result<(), DecodeError<E>> {
        if self.available() >= dst.len() {
            let n = dst.len();
            dst.copy_from_slice(&self.bytes[self.head..self.head + n]);
            self.head += n;
            self.pos += n as u64;
            return Ok(());
        }
        while !dst.is_empty() {
            let n = self.read_required(reader, dst).map_err(|err| err.at(offset))?;
            dst = &mut dst[n..];
        }
        Ok(())
    }
    fn word<E>(&mut self, reader: &mut (impl io::Read + ?Sized)) -> Result<u32, DecodeError<E>> {
        let mut buf = [0; 4];
        self.exact(reader, &mut buf, self.pos)?;
        Ok(u32::from_le_bytes(buf))
    }
    fn try_word<E>(&mut self, reader: &mut (impl io::Read + ?Sized)) -> Result<Option<u32>, DecodeError<E>> {
        if self.fill_buf(reader)? == 0 {
            return Ok(None);
        }
        Ok(Some(self.word(reader)?))
    }
    fn skip<E>(
        &mut self,
        reader: &mut (impl io::Read + ?Sized),
        mut left: u64,
        offset: u64,
    ) -> Result<(), DecodeError<E>> {
        while left != 0 {
            if self.head < self.tail {
                let n = left.min(self.available() as u64) as usize;
                self.head += n;
                self.pos += n as u64;
                left -= n as u64;
            } else {
                self.head = 0;
                self.tail = 0;
                let filled = io::read_required(reader, &mut self.bytes).map_err(|err| err.at(offset))?;
                let n = left.min(filled as u64) as usize;
                self.head = n;
                self.tail = filled;
                self.pos += n as u64;
                left -= n as u64;
            }
        }
        Ok(())
    }
    fn seek(&mut self, reader: &mut (impl io::Seek + ?Sized), pos: u64) -> io::Result<()> {
        if pos >= self.pos && pos - self.pos <= self.available() as u64 {
            let delta = (pos - self.pos) as usize;
            self.head += delta;
            self.pos = pos;
            return Ok(());
        }
        reader.seek(io::SeekFrom::Start(pos))?;
        self.head = 0;
        self.tail = 0;
        self.pos = pos;
        Ok(())
    }
    fn path<E>(
        &mut self,
        reader: &mut (impl io::Read + ?Sized),
        paths: &mut Storage<u8>,
        start: usize,
        len: usize,
        cipher: &mut Cipher,
    ) -> Result<(), DecodeError<E>> {
        let offset = self.pos;
        // Grow only as bytes arrive. A short archive can declare a multi-gigabyte name.
        let mut done = 0;
        while done < len {
            let n = (len - done).min(8192);
            let index = start.checked_add(done).ok_or(DecodeError::WorkspaceTooSmall)?;
            let chunk = paths.region(index, n)?;
            self.exact(reader, chunk, offset)?;
            if cipher.engine.is_older() {
                cipher.xor_path_older(chunk);
            } else {
                cipher.xor_path_vxace(chunk, done);
            }
            done += n;
        }
        Ok(())
    }
}

type SeekFn<R> = fn(&mut Buffer, &mut R, u64) -> io::Result<()>;

/// Bounded plaintext for the current entry. Also implements `std::io::Read` with the `std` feature.
pub struct Payload<'a, R: ?Sized> {
    reader: &'a mut R,
    buf: &'a mut Buffer,
    seek: Option<(u64, SeekFn<R>)>,
    remaining: u32,
    key: u32,
    lane: usize,
    failure: Option<io::ReadFailure>,
}

#[cfg(not(feature = "std"))]
use io::Read as PayloadRead;
#[cfg(feature = "std")]
use std::io::Read as PayloadRead;
impl<R: io::Read + ?Sized> PayloadRead for Payload<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.remaining as usize);
        if n == 0 {
            return Ok(0);
        }
        if let Some(err) = &self.failure {
            return Err(err.kind().into());
        }
        if let Some((pos, seek)) = self.seek.take() {
            if let Err(err) = seek(self.buf, self.reader, pos) {
                let kind = err.kind();
                self.failure = Some(io::ReadFailure::Io(err));
                return Err(kind.into());
            }
        }
        let read = match self.buf.read_required(self.reader, &mut buf[..n]) {
            Ok(n) => n,
            Err(err) => {
                let kind = err.kind();
                self.failure = Some(err);
                return Err(kind.into());
            }
        };
        let mut bytes = &mut buf[..read];
        if self.lane != 0 {
            let n = bytes.len().min(4 - self.lane);
            let (head, tail) = bytes.split_at_mut(n);
            for (byte, mask) in head.iter_mut().zip(&self.key.to_le_bytes()[self.lane..]) {
                *byte ^= mask;
            }
            self.lane = (self.lane + n) % 4;
            if self.lane == 0 {
                self.key = step_older(self.key);
            }
            bytes = tail;
        }
        if !bytes.is_empty() {
            self.key = Cipher::xor_data(self.key, bytes);
            self.lane = bytes.len() % 4;
        }
        self.remaining -= read as u32;
        Ok(read)
    }
}

fn visit<R: io::Read + ?Sized, E>(
    reader: &mut R,
    buf: &mut Buffer,
    path: &[u8],
    size: u32,
    key: u32,
    seek: Option<(u64, SeekFn<R>)>,
    visitor: &mut impl FnMut(&[u8], u32, &mut Payload<'_, R>) -> Result<(), E>,
) -> Result<u32, DecodeError<E>> {
    let mut payload = Payload {
        reader,
        buf,
        seek,
        remaining: size,
        key,
        lane: 0,
        failure: None,
    };
    let result = visitor(path, size, &mut payload);
    if let Some(err) = payload.failure {
        return Err(err.at(buf.pos));
    }
    result.map_err(DecodeError::Visitor)?;
    Ok(payload.remaining)
}

fn decode_older<R: io::Read + ?Sized, E>(
    reader: &mut R,
    buf: &mut Buffer,
    paths: &mut Storage<u8>,
    cipher: &mut Cipher,
    visitor: &mut impl FnMut(&[u8], u32, &mut Payload<'_, R>) -> Result<(), E>,
    mut skip: impl FnMut(&mut R, &mut Buffer, u64, u64) -> Result<(), DecodeError<E>>,
) -> Result<(), DecodeError<E>> {
    let mut count = 0;
    while let Some(raw_len) = buf.try_word(reader)? {
        if count == MAX_ENTRIES {
            return Err(ExtractError::TooManyEntries.into());
        }
        let len = cipher.xor_u32_older(raw_len) as usize;
        buf.path(reader, paths, 0, len, cipher)?;
        let size = cipher.xor_u32_older(buf.word(reader)?);
        let start = buf.pos;
        let left = u64::from(visit(
            reader,
            buf,
            &paths.slice()[..len],
            size,
            cipher.key,
            None,
            visitor,
        )?);
        if left != 0 {
            skip(reader, buf, left, start)?;
        }
        count += 1;
    }
    Ok(())
}

fn decode<R: io::Read + ?Sized, E>(
    reader: &mut R,
    mut paths: Storage<u8>,
    mut records: Storage<Record>,
    mut visitor: impl FnMut(&[u8], u32, &mut Payload<'_, R>) -> Result<(), E>,
) -> Result<(), DecodeError<E>> {
    let mut buf = Buffer::new();
    let mut header = [0; 8];
    buf.exact(reader, &mut header, 0)?;
    let engine = parse_header(header)?;
    let mut cipher = Cipher::new(engine);
    if engine.is_older() {
        return decode_older(
            reader,
            &mut buf,
            &mut paths,
            &mut cipher,
            &mut visitor,
            |reader, buf, left, start| buf.skip(reader, left, start),
        );
    }
    let mut count = 0;
    cipher.key = buf.word(reader)?;
    cipher.update_key_vxace();
    let mut used = 0;
    let mut min_offset = 0;
    // First overlapping record. It is reported in table order, after a truncated table has been ruled out.
    let mut overlap = None;
    loop {
        let pos = buf.pos;
        let offset = buf.word(reader)? ^ cipher.key;
        if offset == 0 {
            break;
        }
        if count == MAX_ENTRIES {
            return Err(ExtractError::TooManyEntries.into());
        }
        let mut rest = [0; 12];
        buf.exact(reader, &mut rest, pos + 4)?;
        let size = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) ^ cipher.key;
        let key = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]) ^ cipher.key;
        let path_len = u32::from_le_bytes([rest[8], rest[9], rest[10], rest[11]]) ^ cipher.key;
        if overlap.is_none() && u64::from(offset) < min_offset {
            overlap = Some((count, pos));
        }
        min_offset = u64::from(offset) + u64::from(size);
        records.region(count, 1)?[0] = Record {
            path_len,
            offset,
            size,
            key,
        };
        buf.path(reader, &mut paths, used, path_len as usize, &mut cipher)?;
        used = used
            .checked_add(path_len as usize)
            .ok_or(DecodeError::WorkspaceTooSmall)?;
        count += 1;
    }
    let mut names = &paths.slice()[..used];
    for (index, record) in records.slice()[..count].iter().enumerate() {
        if let Some((bad, pos)) = overlap {
            if index == bad {
                return Err(ExtractError::Corrupt { offset: pos }.into());
            }
        }
        let offset = u64::from(record.offset);
        if offset < buf.pos {
            return Err(ExtractError::Corrupt {
                offset: super::VXACE_TABLE_START,
            }
            .into());
        }
        if buf.pos < offset {
            buf.skip(reader, offset - buf.pos, offset)?;
        }
        let (path, rest) = names.split_at(record.path_len as usize);
        names = rest;
        let start = buf.pos;
        let left = u64::from(visit(
            reader,
            &mut buf,
            path,
            record.size,
            record.key,
            None,
            &mut visitor,
        )?);
        if left != 0 {
            buf.skip(reader, left, start)?;
        }
    }
    Ok(())
}

/// Processes entries from a forward-only stream.
///
/// XP/VX needs room for its largest path and zero records.
/// VX Ace needs room for all path bytes and one record per entry. Unread payload bytes are skipped.
/// The decoder stops after the final VX Ace payload or an empty table's terminator.
///
/// # Errors
/// Returns a workspace, format, transport, or visitor error. Earlier visits may have succeeded.
pub fn decrypt<R: io::Read + ?Sized, E>(
    reader: &mut R,
    paths: &mut [u8],
    records: &mut [Record],
    visitor: impl FnMut(&[u8], u32, &mut Payload<'_, R>) -> Result<(), E>,
) -> Result<(), DecodeError<E>> {
    decode(reader, Storage::Fixed(paths), Storage::Fixed(records), visitor)
}

/// Processes entries with fallibly allocated metadata workspace.
///
/// # Errors
/// Returns the same errors as [`decrypt`]. Allocation failure yields [`DecodeError::WorkspaceTooSmall`].
#[cfg(feature = "alloc")]
pub fn decrypt_alloc<R: io::Read + ?Sized, E>(
    reader: &mut R,
    visitor: impl FnMut(&[u8], u32, &mut Payload<'_, R>) -> Result<(), E>,
) -> Result<(), DecodeError<E>> {
    decode(
        reader,
        Storage::Growing(alloc::vec::Vec::new()),
        Storage::Growing(alloc::vec::Vec::new()),
        visitor,
    )
}

fn stream_end<R: io::Seek + ?Sized>(buf: &Buffer, reader: &mut R) -> io::Result<u64> {
    // Seeking past the end succeeds, so an empty payload or skipped tail there would pass without an error.
    // The reader then returns to where the buffer's bytes end.
    let end = reader.seek(io::SeekFrom::End(0))?;
    reader.seek(io::SeekFrom::Start(buf.pos + buf.available() as u64))?;
    Ok(end)
}

fn decode_seek<R: io::Read + io::Seek + ?Sized, E>(
    reader: &mut R,
    mut paths: Storage<u8>,
    mut visitor: impl FnMut(&[u8], u32, &mut Payload<'_, R>) -> Result<(), E>,
) -> Result<(), DecodeError<E>> {
    let mut buf = Buffer::new();
    let mut header = [0; 8];
    buf.exact(reader, &mut header, 0)?;
    let engine = parse_header(header)?;
    let mut cipher = Cipher::new(engine);
    if engine.is_older() {
        let end = stream_end(&buf, reader)?;
        return decode_older(
            reader,
            &mut buf,
            &mut paths,
            &mut cipher,
            &mut visitor,
            |reader, buf, left, start| {
                let target = buf
                    .pos
                    .checked_add(left)
                    .filter(|&pos| pos <= end)
                    .ok_or(ExtractError::Truncated { offset: start })?;
                buf.seek(reader, target)?;
                Ok(())
            },
        );
    }
    cipher.key = buf.word(reader)?;
    cipher.update_key_vxace();
    let end = stream_end(&buf, reader)?;
    let mut count = 0usize;
    let mut min_offset = 0u64;
    let mut first_offset: Option<u64> = None;
    loop {
        let pos = buf.pos;
        let offset = buf.word(reader)? ^ cipher.key;
        if offset == 0 {
            break;
        }
        if count == MAX_ENTRIES {
            return Err(ExtractError::TooManyEntries.into());
        }
        let mut rest = [0; 12];
        buf.exact(reader, &mut rest, pos + 4)?;
        let size = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) ^ cipher.key;
        let key = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]) ^ cipher.key;
        let path_len = u32::from_le_bytes([rest[8], rest[9], rest[10], rest[11]]) ^ cipher.key;
        if u64::from(offset) < min_offset {
            return Err(ExtractError::Corrupt { offset: pos }.into());
        }
        min_offset = u64::from(offset) + u64::from(size);
        if first_offset.is_none() {
            first_offset = Some(u64::from(offset));
        }
        buf.path(reader, &mut paths, 0, path_len as usize, &mut cipher)?;
        let next_table_pos = buf.pos;
        let min_content = next_table_pos + size_of::<u32>() as u64;
        if first_offset.is_some_and(|first| first < min_content) {
            return Err(ExtractError::Corrupt {
                offset: super::VXACE_TABLE_START,
            }
            .into());
        }
        if u64::from(offset) + u64::from(size) > end {
            return Err(ExtractError::Truncated {
                offset: u64::from(offset),
            }
            .into());
        }
        visit(
            reader,
            &mut buf,
            &paths.slice()[..path_len as usize],
            size,
            key,
            Some((u64::from(offset), Buffer::seek)),
            &mut visitor,
        )?;
        if buf.pos != next_table_pos {
            buf.seek(reader, next_table_pos)?;
        }
        count += 1;
    }
    Ok(())
}

/// Processes entries from a seekable stream.
///
/// Needs room only for the largest single path and zero records, even for VX Ace. Unread payload bytes are skipped.
/// The archive must start at the stream's start, and VX Ace payloads must end before the stream does.
///
/// # Errors
/// Returns a workspace, format, transport, or visitor error. Earlier visits may have succeeded.
pub fn decrypt_seek<R: io::Read + io::Seek + ?Sized, E>(
    reader: &mut R,
    paths: &mut [u8],
    visitor: impl FnMut(&[u8], u32, &mut Payload<'_, R>) -> Result<(), E>,
) -> Result<(), DecodeError<E>> {
    decode_seek(reader, Storage::Fixed(paths), visitor)
}

/// Processes entries from a seekable stream with fallibly allocated path storage.
///
/// # Errors
/// Returns the same errors as [`decrypt_seek`]. Allocation failure yields [`DecodeError::WorkspaceTooSmall`].
#[cfg(feature = "alloc")]
pub fn decrypt_seek_alloc<R: io::Read + io::Seek + ?Sized, E>(
    reader: &mut R,
    visitor: impl FnMut(&[u8], u32, &mut Payload<'_, R>) -> Result<(), E>,
) -> Result<(), DecodeError<E>> {
    decode_seek(reader, Storage::Growing(alloc::vec::Vec::new()), visitor)
}
