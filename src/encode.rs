use super::{
    ARCHIVE_HEADER, ArchiveEntry, Cipher, ENCRYPTION_KEY, EncryptError, Engine, VXACE_RECORD_SIZE, VXACE_TABLE_START,
    archive_size, buffered_size, io,
};
use core::{borrow::Borrow, fmt, mem::MaybeUninit, ptr, slice};

/// Stable entry metadata and a payload reader positioned at its first byte.
/// Every metadata pass must yield the same entries in the same order.
pub trait EntrySource {
    fn path(&self) -> &[u8];
    fn size(&self) -> usize;
    /// Opens the payload at byte zero.
    ///
    /// # Errors
    /// Returns the source error if the payload cannot be opened.
    fn open(&self) -> io::Result<impl io::Read>;
    #[doc(hidden)]
    fn data_slice(&self) -> Option<&[u8]> {
        None
    }
}

impl EntrySource for ArchiveEntry<'_> {
    fn path(&self) -> &[u8] {
        self.path
    }
    fn size(&self) -> usize {
        self.data.len()
    }
    fn open(&self) -> io::Result<impl io::Read> {
        Ok(self.data)
    }
    fn data_slice(&self) -> Option<&[u8]> {
        Some(self.data)
    }
}
impl<T: EntrySource + ?Sized> EntrySource for &T {
    fn path(&self) -> &[u8] {
        (**self).path()
    }
    fn size(&self) -> usize {
        (**self).size()
    }
    fn open(&self) -> io::Result<impl io::Read> {
        (**self).open()
    }
    fn data_slice(&self) -> Option<&[u8]> {
        (**self).data_slice()
    }
}

/// Format/metadata failure or an error opening, reading or writing a stream.
#[derive(Debug)]
pub enum EncodeError {
    Archive(EncryptError),
    Io(io::Error),
}
impl From<EncryptError> for EncodeError {
    fn from(err: EncryptError) -> Self {
        Self::Archive(err)
    }
}
impl From<io::Error> for EncodeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Archive(err) => err.fmt(f),
            Self::Io(err) => err.fmt(f),
        }
    }
}
impl core::error::Error for EncodeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Archive(err) => err,
            Self::Io(err) => err,
        })
    }
}

struct Layout {
    size: u32,
    payload: u32,
    count: usize,
}
fn layout<I: Iterator<Item = impl EntrySource>>(entries: I, engine: Engine) -> Result<Layout, EncryptError> {
    let mut count = 0;
    let mut payload = 0u32;
    let size = archive_size(
        engine,
        entries.map(|entry| {
            count += 1;
            let len = entry.size();
            // archive_size rejects any length or total beyond u32.
            payload = payload.wrapping_add(len as u32);
            (entry.path().len(), len)
        }),
    )?;
    Ok(Layout { size, payload, count })
}

trait Output {
    fn put(&mut self, buf: &[u8]) -> Result<(), EncodeError>;
    fn put_path(&mut self, cipher: &mut Cipher, bytes: &[u8]) -> Result<(), EncodeError>;
    fn put_payload(&mut self, key: u32, size: usize, entry: &impl EntrySource) -> Result<(), EncodeError>;
    fn check_record(&self, _pos: u32, _record: &[u8; 16]) -> Result<(), EncryptError> {
        Ok(())
    }
    fn flush(&mut self) -> Result<(), EncodeError> {
        Ok(())
    }
}
struct Stream<'a, W: ?Sized> {
    writer: &'a mut W,
    buf: [u8; 8192],
    len: usize,
}
impl<'a, W: io::Write + ?Sized> Stream<'a, W> {
    const fn new(writer: &'a mut W) -> Self {
        Self {
            writer,
            buf: [0; 8192],
            len: 0,
        }
    }
}
impl<W: io::Write + ?Sized> Output for Stream<'_, W> {
    fn put(&mut self, src: &[u8]) -> Result<(), EncodeError> {
        if self.len + src.len() <= self.buf.len() {
            self.buf[self.len..self.len + src.len()].copy_from_slice(src);
            self.len += src.len();
            return Ok(());
        }
        self.flush()?;
        self.buf[..src.len()].copy_from_slice(src);
        self.len = src.len();
        Ok(())
    }
    fn put_path(&mut self, cipher: &mut Cipher, mut bytes: &[u8]) -> Result<(), EncodeError> {
        let mut done = 0;
        while !bytes.is_empty() {
            if self.len == self.buf.len() {
                self.flush()?;
            }
            let n = bytes.len().min(self.buf.len() - self.len);
            let (head, tail) = bytes.split_at(n);
            let dst = &mut self.buf[self.len..self.len + n];
            dst.copy_from_slice(head);
            if cipher.engine.is_older() {
                cipher.xor_path_older(dst);
            } else {
                cipher.xor_path_vxace(dst, done);
            }
            self.len += n;
            done += n;
            bytes = tail;
        }
        Ok(())
    }
    fn put_payload(&mut self, mut key: u32, size: usize, entry: &impl EntrySource) -> Result<(), EncodeError> {
        if let Some(mut bytes) = entry.data_slice() {
            if bytes.len() != size {
                return Err(EncryptError::ChangedEntries.into());
            }
            while !bytes.is_empty() {
                let mut avail = self.buf.len() - self.len;
                if avail < 4 {
                    self.flush()?;
                    avail = self.buf.len();
                }
                // Keep non-final chunks 4-byte aligned so Cipher::xor_data advances `key` cleanly.
                let chunk_cap = if bytes.len() > avail { avail & !3 } else { avail };
                let n = bytes.len().min(chunk_cap);
                let (head, tail) = bytes.split_at(n);
                let dst = &mut self.buf[self.len..self.len + n];
                dst.copy_from_slice(head);
                key = Cipher::xor_data(key, dst);
                self.len += n;
                bytes = tail;
            }
            return Ok(());
        }
        let mut reader = entry.open()?;
        let mut left = size;
        while left != 0 {
            let mut avail = self.buf.len() - self.len;
            if avail < 4 {
                self.flush()?;
                avail = self.buf.len();
            }
            let chunk_cap = if left > avail { avail & !3 } else { avail };
            let n = left.min(chunk_cap);
            let dst = &mut self.buf[self.len..self.len + n];
            io::fill(&mut reader, dst).map_err(|err| match err {
                io::ReadFailure::Eof => EncodeError::Archive(EncryptError::ChangedEntries),
                io::ReadFailure::Io(err) => EncodeError::Io(err),
            })?;
            key = Cipher::xor_data(key, dst);
            self.len += n;
            left -= n;
        }
        if io::read_some(&mut reader, &mut [0; 1])? != 0 {
            return Err(EncryptError::ChangedEntries.into());
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), EncodeError> {
        if self.len != 0 {
            io::write_all(self.writer, &self.buf[..self.len])?;
            self.len = 0;
        }
        Ok(())
    }
}

struct Buffer<'a> {
    bytes: &'a mut [MaybeUninit<u8>],
    written: usize,
}
impl Buffer<'_> {
    fn alloc_slice(&mut self, len: usize) -> Result<&mut [MaybeUninit<u8>], EncryptError> {
        let dst = self.bytes[self.written..]
            .get_mut(..len)
            .ok_or(EncryptError::ChangedEntries)?;
        self.written += len;
        Ok(dst)
    }
}
impl Output for Buffer<'_> {
    fn put(&mut self, buf: &[u8]) -> Result<(), EncodeError> {
        let dst = self.alloc_slice(buf.len())?;
        // SAFETY: the exclusive destination has room for all source bytes and cannot overlap them.
        unsafe {
            ptr::copy_nonoverlapping(buf.as_ptr(), dst.as_mut_ptr().cast(), buf.len());
        }
        Ok(())
    }
    fn put_path(&mut self, cipher: &mut Cipher, bytes: &[u8]) -> Result<(), EncodeError> {
        let dst = self.alloc_slice(bytes.len())?;
        // SAFETY: the exclusive destination has room for all source bytes and cannot overlap them.
        let init = unsafe {
            let ptr: *mut u8 = dst.as_mut_ptr().cast();
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            slice::from_raw_parts_mut(ptr, bytes.len())
        };
        if cipher.engine.is_older() {
            cipher.xor_path_older(init);
        } else {
            cipher.xor_path_vxace(init, 0);
        }
        Ok(())
    }
    fn put_payload(&mut self, key: u32, size: usize, entry: &impl EntrySource) -> Result<(), EncodeError> {
        let Some(bytes) = entry.data_slice() else {
            unreachable!();
        };
        let dst = self.alloc_slice(size)?;
        // SAFETY: the exclusive destination has room for all source bytes and cannot overlap them.
        let init = unsafe {
            let ptr: *mut u8 = dst.as_mut_ptr().cast();
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, size);
            slice::from_raw_parts_mut(ptr, size)
        };
        Cipher::xor_data(key, init);
        Ok(())
    }
    fn check_record(&self, pos: u32, record: &[u8; 16]) -> Result<(), EncryptError> {
        // SAFETY: alloc_slice/put initializes every byte before written.
        let prefix = unsafe { slice::from_raw_parts(self.bytes.as_ptr().cast(), self.written) };
        if prefix.get(pos as usize..).and_then(|tail| tail.get(..16)) != Some(record) {
            return Err(EncryptError::ChangedEntries);
        }
        Ok(())
    }
}

fn encode<I>(entries: I, engine: Engine, key: u32, layout: &Layout, out: &mut impl Output) -> Result<(), EncodeError>
where
    I: Iterator + Clone,
    I::Item: EntrySource,
{
    let mut cipher = Cipher::new(engine);
    out.put(ARCHIVE_HEADER)?;
    out.put(&[engine as u8])?;
    let first_data = layout.size - layout.payload;
    if engine.is_vx_ace() {
        cipher.key = key;
        out.put(&key.to_le_bytes())?;
        cipher.update_key_vxace();
        let mut count = 0;
        let mut offset = first_data;
        let mut table_end = VXACE_TABLE_START as u32 + VXACE_RECORD_SIZE as u32;
        for entry in entries.clone() {
            count += 1;
            let name = entry.path();
            let size = u32::try_from(entry.size()).map_err(|_| EncryptError::ChangedEntries)?;
            let len = u32::try_from(name.len()).map_err(|_| EncryptError::ChangedEntries)?;
            out.put(&cipher.vxace_record(offset, size, len))?;
            offset = offset.checked_add(size).ok_or(EncryptError::ChangedEntries)?;
            table_end = table_end
                .checked_add(16)
                .and_then(|n| n.checked_add(len))
                .ok_or(EncryptError::ChangedEntries)?;
            if count > layout.count || table_end > first_data || offset > layout.size {
                return Err(EncryptError::ChangedEntries.into());
            }
            out.put_path(&mut cipher, name)?;
        }
        if count != layout.count || offset != layout.size || table_end != first_data {
            return Err(EncryptError::ChangedEntries.into());
        }
        out.put(&cipher.vxace_terminator())?;
    }

    let mut offset = if engine.is_older() { 8 } else { first_data };
    let mut table_pos = VXACE_TABLE_START as u32;
    let mut count = 0;
    for entry in entries {
        count += 1;
        let name = entry.path();
        let size = u32::try_from(entry.size()).map_err(|_| EncryptError::ChangedEntries)?;
        let len = u32::try_from(name.len()).map_err(|_| EncryptError::ChangedEntries)?;
        if engine.is_older() {
            offset = offset
                .checked_add(8)
                .and_then(|n| n.checked_add(len))
                .ok_or(EncryptError::ChangedEntries)?;
            out.put(&cipher.xor_u32_older(len).to_le_bytes())?;
            out.put_path(&mut cipher, name)?;
            out.put(&cipher.xor_u32_older(size).to_le_bytes())?;
        } else {
            out.check_record(table_pos, &cipher.vxace_record(offset, size, len))?;
            table_pos = table_pos
                .checked_add(16)
                .and_then(|n| n.checked_add(len))
                .ok_or(EncryptError::ChangedEntries)?;
        }
        offset = offset.checked_add(size).ok_or(EncryptError::ChangedEntries)?;
        if count > layout.count || offset > layout.size {
            return Err(EncryptError::ChangedEntries.into());
        }
        out.put_payload(cipher.key, size as usize, &entry)?;
    }
    if count != layout.count || offset != layout.size || (engine.is_vx_ace() && table_pos != first_data - 16) {
        return Err(EncryptError::ChangedEntries.into());
    }
    out.flush()
}

/// Emits a complete archive to a forward-only writer.
///
/// Metadata must be replayable. Each payload is opened once and must end at its declared length.
///
/// # Errors
/// Returns format, source, or destination errors. The destination may contain a partial archive.
pub fn encrypt<I>(entries: I, engine: Engine, writer: &mut (impl io::Write + ?Sized)) -> Result<(), EncodeError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: EntrySource,
{
    let iter = entries.into_iter();
    let layout = layout(iter.clone(), engine)?;
    encode(iter, engine, ENCRYPTION_KEY, &layout, &mut Stream::new(writer))
}

/// Emits a complete archive to a seekable writer without an up-front layout pass.
///
/// XP/VX writes entries in a single pass. VX Ace writes placeholder table records on the first pass, streams payloads
/// sequentially, and seeks back to patch each table record.
///
/// # Errors
/// Returns format, source, or destination errors. The destination may contain a partial archive.
pub fn encrypt_seek<I>(
    entries: I,
    engine: Engine,
    writer: &mut (impl io::Write + io::Seek + ?Sized),
) -> Result<(), EncodeError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: EntrySource,
{
    let base = writer.seek(io::SeekFrom::Current(0))?;
    let mut out = Stream::new(writer);
    let mut cipher = Cipher::new(engine);
    out.put(ARCHIVE_HEADER)?;
    out.put(&[engine as u8])?;
    if engine.is_older() {
        let mut pos = 8u32;
        for (count, entry) in entries.into_iter().enumerate() {
            if count == super::MAX_ENTRIES {
                return Err(EncryptError::TooManyEntries.into());
            }
            let name = entry.path();
            let len = u32::try_from(name.len()).map_err(|_| EncryptError::TooLarge)?;
            let size = u32::try_from(entry.size()).map_err(|_| EncryptError::TooLarge)?;
            pos = pos
                .checked_add(8)
                .and_then(|n| n.checked_add(len))
                .and_then(|n| n.checked_add(size))
                .ok_or(EncryptError::TooLarge)?;
            out.put(&cipher.xor_u32_older(len).to_le_bytes())?;
            out.put_path(&mut cipher, name)?;
            out.put(&cipher.xor_u32_older(size).to_le_bytes())?;
            out.put_payload(cipher.key, size as usize, &entry)?;
        }
        return out.flush();
    }

    let iter = entries.into_iter();
    cipher.key = ENCRYPTION_KEY;
    out.put(&ENCRYPTION_KEY.to_le_bytes())?;
    cipher.update_key_vxace();
    let mut count = 0usize;
    let mut table_end = VXACE_TABLE_START as u32 + VXACE_RECORD_SIZE as u32;
    for entry in iter.clone() {
        if count == super::MAX_ENTRIES {
            return Err(EncryptError::TooManyEntries.into());
        }
        count += 1;
        let name = entry.path();
        let len = u32::try_from(name.len()).map_err(|_| EncryptError::TooLarge)?;
        table_end = table_end
            .checked_add(VXACE_RECORD_SIZE as u32)
            .and_then(|n| n.checked_add(len))
            .ok_or(EncryptError::TooLarge)?;
        out.put(&[0; VXACE_RECORD_SIZE])?;
        out.put_path(&mut cipher, name)?;
    }
    out.put(&cipher.vxace_terminator())?;
    out.flush()?;

    let first_data = table_end;
    let mut offset = first_data;
    let mut table_pos = VXACE_TABLE_START as u32;
    let mut count2 = 0usize;
    for entry in iter {
        count2 += 1;
        let name = entry.path();
        let len = u32::try_from(name.len()).map_err(|_| EncryptError::ChangedEntries)?;
        let size = u32::try_from(entry.size()).map_err(|_| EncryptError::TooLarge)?;
        let next_offset = offset.checked_add(size).ok_or(EncryptError::TooLarge)?;
        let next_table_pos = table_pos
            .checked_add(VXACE_RECORD_SIZE as u32)
            .and_then(|n| n.checked_add(len))
            .ok_or(EncryptError::ChangedEntries)?;
        if count2 > count || next_table_pos > first_data {
            return Err(EncryptError::ChangedEntries.into());
        }
        out.put_payload(cipher.key, size as usize, &entry)?;
        out.flush()?;
        out.writer.seek(io::SeekFrom::Start(base + u64::from(table_pos)))?;
        io::write_all(out.writer, &cipher.vxace_record(offset, size, len))?;
        out.writer.seek(io::SeekFrom::Start(base + u64::from(next_offset)))?;
        offset = next_offset;
        table_pos = next_table_pos;
    }
    if count2 != count || table_pos != first_data - VXACE_RECORD_SIZE as u32 {
        return Err(EncryptError::ChangedEntries.into());
    }
    Ok(())
}

fn buffered<'a, I>(
    entries: I,
    engine: Engine,
    key: u32,
    layout: &Layout,
    bytes: &'a mut [MaybeUninit<u8>],
) -> Result<&'a mut [u8], EncryptError>
where
    I: Iterator + Clone,
    I::Item: EntrySource,
{
    let size = buffered_size(layout.size)?;
    let bytes = bytes.get_mut(..size).ok_or(EncryptError::BufferTooSmall)?;
    let mut output = Buffer { bytes, written: 0 };
    encode(entries, engine, key, layout, &mut output).map_err(|err| match err {
        EncodeError::Archive(err) => err,
        // Buffered callers always use infallible slice sources and the bounded Buffer sink.
        EncodeError::Io(_) => unreachable!(),
    })?;
    debug_assert_eq!(output.written, size);
    // SAFETY: Buffer initialized its entire prefix and encode verified the final archive size.
    Ok(unsafe { slice::from_raw_parts_mut(bytes.as_mut_ptr().cast(), size) })
}

/// Encrypts borrowed entries into uninitialized storage with an explicit VX Ace table seed.
///
/// # Errors
/// Returns a size, capacity, entry limit, or changed metadata error.
pub fn encrypt_with_key<'e, I>(
    entries: I,
    engine: Engine,
    bytes: &mut [MaybeUninit<u8>],
    key: u32,
) -> Result<&mut [u8], EncryptError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    let iter = entries.into_iter().map(|e| *e.borrow());
    let layout = layout(iter.clone(), engine)?;
    buffered(iter, engine, key, &layout, bytes)
}
/// Encrypts into the initialized prefix of caller-owned storage.
///
/// # Errors
/// Returns the same errors as [`encrypt_with_key`].
pub fn encrypt_uninit<'e, I>(
    entries: I,
    engine: Engine,
    bytes: &mut [MaybeUninit<u8>],
) -> Result<&mut [u8], EncryptError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    encrypt_with_key(entries, engine, bytes, ENCRYPTION_KEY)
}
/// Encrypts into caller-owned storage and returns the written prefix.
///
/// # Errors
/// Returns [`EncryptError::BufferTooSmall`] for insufficient capacity or a format error.
pub fn encrypt_to_slice<'e, I>(entries: I, engine: Engine, bytes: &mut [u8]) -> Result<&mut [u8], EncryptError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    // SAFETY: MaybeUninit<u8> has u8's layout and the encoder only writes initialized bytes.
    encrypt_uninit(entries, engine, unsafe {
        &mut *(core::ptr::from_mut(bytes) as *mut [MaybeUninit<u8>])
    })
}
/// Allocates exactly the required archive storage.
///
/// # Errors
/// Returns a format error for invalid metadata or [`EncryptError::TooLarge`] on allocation failure.
#[cfg(feature = "alloc")]
pub fn encrypt_to_vec<'e, I>(entries: I, engine: Engine) -> Result<alloc::vec::Vec<u8>, EncryptError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    let iter = entries.into_iter().map(|e| *e.borrow());
    let layout = layout(iter.clone(), engine)?;
    let size = buffered_size(layout.size)?;
    let mut bytes = alloc::vec::Vec::new();
    bytes.try_reserve_exact(size).map_err(|_| EncryptError::TooLarge)?;
    buffered(iter, engine, ENCRYPTION_KEY, &layout, bytes.spare_capacity_mut())?;
    // SAFETY: buffered successfully initialized size bytes.
    unsafe {
        bytes.set_len(size);
    }
    Ok(bytes)
}
