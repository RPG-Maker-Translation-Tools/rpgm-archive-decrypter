//! Pack entries into an archive. [`encrypt`] writes to a stream,
//! [`encrypt_to_slice`] and [`encrypt_uninit`] fill your buffer and [`encrypt_to_vec`]
//! allocates one. Implement [`EntrySource`] to read payloads on demand, and use
//! [`encrypt_with_key`] to choose the VX Ace key.
//!
//! ```
//! use rpgmad_lib::{ArchiveEntry, Engine, encrypt, encrypt_to_slice};
//!
//! let entry = ArchiveEntry { path: b"Data\\Items.rvdata2", data: b"items" };
//! let mut bytes = [0; 128];
//! let archive = encrypt_to_slice([entry], Engine::Vxace, &mut bytes).unwrap();
//!
//! let mut streamed = [0; 128];
//! encrypt([entry], Engine::Vxace, &mut &mut streamed[..]).unwrap();
//! assert_eq!(archive, &streamed[..archive.len()]);
//! ```

use super::{
    ARCHIVE_HEADER, ArchiveEntry, Cipher, ENCRYPTION_KEY, EncryptError, Engine, archive_size, buffered_size, io,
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
        // `Display` already shows the inner error, so the chain continues from its source.
        match self {
            Self::Archive(err) => err.source(),
            Self::Io(err) => err.source(),
        }
    }
}

struct Layout {
    size: u32,
    payload: u32,
}
fn layout<I: Iterator<Item = impl EntrySource>>(entries: I, engine: Engine) -> Result<Layout, EncryptError> {
    let mut payload = 0u32;
    let size = archive_size(
        engine,
        entries.map(|entry| {
            let len = entry.size();
            // archive_size rejects any length or total beyond u32.
            payload = payload.wrapping_add(len as u32);
            (entry.path().len(), len)
        }),
    )?;
    Ok(Layout { size, payload })
}

/// What [`Stream`] gathers before writing. Without `std` it stays small, as stacks there often are.
const STREAM_BUFFER: usize = if cfg!(feature = "std") { 32 * 1024 } else { 8 * 1024 };

trait Output<E> {
    fn put(&mut self, buf: &[u8]) -> Result<(), EncodeError>;
    fn put_path(&mut self, cipher: &mut Cipher, bytes: &[u8]) -> Result<(), EncodeError>;
    fn put_payload(&mut self, key: u32, size: usize, entry: &E) -> Result<(), EncodeError>;
    fn finish(&mut self) -> Result<(), EncodeError> {
        Ok(())
    }
}
struct Stream<'a, W: ?Sized> {
    writer: &'a mut W,
    buf: [u8; STREAM_BUFFER],
    len: usize,
    flushed: u64,
    size: u32,
}
impl<'a, W: io::Write + ?Sized> Stream<'a, W> {
    #[allow(clippy::large_stack_arrays)]
    const fn new(writer: &'a mut W, size: u32) -> Self {
        Self {
            writer,
            buf: [0; STREAM_BUFFER],
            len: 0,
            flushed: 0,
            size,
        }
    }
    fn flush(&mut self) -> Result<(), EncodeError> {
        if self.len != 0 {
            io::write_all(self.writer, &self.buf[..self.len])?;
            self.flushed += self.len as u64;
            self.len = 0;
        }
        Ok(())
    }
}
impl<W: io::Write + ?Sized, E: EntrySource> Output<E> for Stream<'_, W> {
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
            cipher.xor_path(dst, done);
            self.len += n;
            done += n;
            bytes = tail;
        }
        Ok(())
    }
    fn put_payload(&mut self, mut key: u32, size: usize, entry: &E) -> Result<(), EncodeError> {
        let mut reader = entry.open()?;
        let mut left = size;
        while left != 0 {
            let mut avail = self.buf.len() - self.len;
            if avail < 4 {
                self.flush()?;
                avail = self.buf.len();
            }
            // Keep non-final chunks 4-byte aligned so Cipher::xor_data advances `key` cleanly.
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
    fn finish(&mut self) -> Result<(), EncodeError> {
        self.flush()?;
        // The VX Ace table and the payloads ask for sizes separately, so only the total shows that they agreed.
        if self.flushed != u64::from(self.size) {
            return Err(EncryptError::ChangedEntries.into());
        }
        Ok(())
    }
}

struct Buffer<'a> {
    bytes: &'a mut [MaybeUninit<u8>],
    written: usize,
}
impl Buffer<'_> {
    /// Copies `src` after what's written and returns the copy.
    fn append(&mut self, src: &[u8]) -> Result<&mut [u8], EncryptError> {
        let dst = self.bytes[self.written..]
            .get_mut(..src.len())
            .ok_or(EncryptError::ChangedEntries)?;
        self.written += src.len();
        // SAFETY: the exclusive destination has room for all source bytes and cannot overlap them, so the copy
        // initializes all of it.
        Ok(unsafe {
            let ptr: *mut u8 = dst.as_mut_ptr().cast();
            ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len());
            slice::from_raw_parts_mut(ptr, src.len())
        })
    }
}
impl Output<ArchiveEntry<'_>> for Buffer<'_> {
    fn put(&mut self, buf: &[u8]) -> Result<(), EncodeError> {
        self.append(buf)?;
        Ok(())
    }
    fn put_path(&mut self, cipher: &mut Cipher, bytes: &[u8]) -> Result<(), EncodeError> {
        cipher.xor_path(self.append(bytes)?, 0);
        Ok(())
    }
    fn put_payload(&mut self, key: u32, _size: usize, entry: &ArchiveEntry<'_>) -> Result<(), EncodeError> {
        Cipher::xor_data(key, self.append(entry.data)?);
        Ok(())
    }
}

fn encode<I>(
    entries: I,
    engine: Engine,
    key: u32,
    layout: &Layout,
    out: &mut impl Output<I::Item>,
) -> Result<(), EncodeError>
where
    I: Iterator + Clone,
    I::Item: EntrySource,
{
    let mut cipher = Cipher::new(engine);
    out.put(ARCHIVE_HEADER)?;
    out.put(&[engine as u8])?;
    if engine.is_vx_ace() {
        cipher.key = key;
        out.put(&key.to_le_bytes())?;
        cipher.update_key_vxace();
        let mut offset = layout.size - layout.payload;
        for entry in entries.clone() {
            let name = entry.path();
            let size = entry.size() as u32;
            out.put(&cipher.vxace_record(offset, size, name.len() as u32))?;
            offset = offset.wrapping_add(size);
            out.put_path(&mut cipher, name)?;
        }
        out.put(&cipher.vxace_terminator())?;
    }

    for entry in entries {
        let size = entry.size();
        if engine.is_older() {
            let name = entry.path();
            out.put(&cipher.xor_u32_older(name.len() as u32).to_le_bytes())?;
            out.put_path(&mut cipher, name)?;
            out.put(&cipher.xor_u32_older(size as u32).to_le_bytes())?;
        }
        out.put_payload(cipher.key, size, &entry)?;
    }
    out.finish()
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
    encode(
        iter,
        engine,
        ENCRYPTION_KEY,
        &layout,
        &mut Stream::new(writer, layout.size),
    )
}

fn buffered<'a, 'e, I>(
    entries: I,
    engine: Engine,
    key: u32,
    layout: &Layout,
    bytes: &'a mut [MaybeUninit<u8>],
) -> Result<&'a mut [u8], EncryptError>
where
    I: Iterator<Item = ArchiveEntry<'e>> + Clone,
{
    let size = buffered_size(layout.size)?;
    let bytes = bytes.get_mut(..size).ok_or(EncryptError::BufferTooSmall)?;
    let mut output = Buffer { bytes, written: 0 };
    encode(entries, engine, key, layout, &mut output).map_err(|err| match err {
        EncodeError::Archive(err) => err,
        // Buffered callers always use infallible slice sources and the bounded Buffer sink.
        EncodeError::Io(_) => unreachable!(),
    })?;
    if output.written != size {
        return Err(EncryptError::ChangedEntries);
    }
    // SAFETY: Buffer initialized its written prefix, which was just checked to be all `size` bytes.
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
