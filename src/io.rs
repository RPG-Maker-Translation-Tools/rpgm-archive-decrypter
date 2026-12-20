//! Blocking byte streams for core-only and standard-library targets. [`Read`], [`Write`] and
//! [`Seek`] cover every `std::io` stream when `std` is enabled. [`read_exact`] and
//! [`write_all`] finish short transfers.
//!
//! ```
//! use rpgmad_lib::io;
//!
//! let mut buf = [0; 5];
//! io::write_all(&mut &mut buf[..], b"items").unwrap();
//! let mut copy = [0; 5];
//! io::read_exact(&mut &buf[..], &mut copy).unwrap();
//! assert_eq!(&copy, b"items");
//! ```
#[cfg(feature = "std")]
pub use std::io::{Error, ErrorKind, Result, SeekFrom};

#[cfg(not(feature = "std"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    Interrupted,
    UnexpectedEof,
    WriteZero,
    InvalidData,
    InvalidInput,
    Other,
    OutOfMemory,
}

#[cfg(not(feature = "std"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeekFrom {
    Start(u64),
    End(i64),
    Current(i64),
}

#[cfg(not(feature = "std"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(ErrorKind);
#[cfg(not(feature = "std"))]
impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self(kind)
    }
}
#[cfg(not(feature = "std"))]
pub type Result<T> = core::result::Result<T, Error>;
#[cfg(not(feature = "std"))]
impl Error {
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.0
    }
}
#[cfg(not(feature = "std"))]
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}
#[cfg(not(feature = "std"))]
impl core::error::Error for Error {}

/// A successful read fills a prefix of the buffer. Zero on a nonempty request means EOF.
pub trait Read {
    /// # Errors
    /// Returns the transport error if no bytes could be read.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;
}

/// A successful write consumes a prefix of the buffer.
pub trait Write {
    /// # Errors
    /// Returns the transport error if no bytes could be written.
    fn write(&mut self, buf: &[u8]) -> Result<usize>;
}

/// A stream with a seekable byte cursor.
pub trait Seek {
    /// Seeks to an offset, in bytes, in a stream and returns the new position from the start.
    ///
    /// # Errors
    /// Returns the transport error if seeking fails or overflows.
    fn seek(&mut self, pos: SeekFrom) -> Result<u64>;
}

#[cfg(feature = "std")]
impl<T: std::io::Read + ?Sized> Read for T {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        std::io::Read::read(self, buf)
    }
}
#[cfg(feature = "std")]
impl<T: std::io::Write + ?Sized> Write for T {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        std::io::Write::write(self, buf)
    }
}
#[cfg(feature = "std")]
impl<T: std::io::Seek + ?Sized> Seek for T {
    fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
        std::io::Seek::seek(self, pos)
    }
}

#[cfg(not(feature = "std"))]
impl Read for &[u8] {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let (head, tail) = self.split_at(buf.len().min(self.len()));
        buf[..head.len()].copy_from_slice(head);
        *self = tail;
        Ok(head.len())
    }
}
#[cfg(not(feature = "std"))]
impl Write for &mut [u8] {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let count = buf.len().min(self.len());
        let (head, tail) = core::mem::take(self).split_at_mut(count);
        head.copy_from_slice(&buf[..count]);
        *self = tail;
        Ok(count)
    }
}
#[cfg(all(feature = "alloc", not(feature = "std")))]
impl Write for alloc::vec::Vec<u8> {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.try_reserve(buf.len()).map_err(|_| ErrorKind::OutOfMemory)?;
        self.extend_from_slice(buf);
        Ok(buf.len())
    }
}
#[cfg(not(feature = "std"))]
impl<T: Read + ?Sized> Read for &mut T {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        (**self).read(buf)
    }
}
#[cfg(not(feature = "std"))]
impl<T: Write + ?Sized> Write for &mut T {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        (**self).write(buf)
    }
}
#[cfg(not(feature = "std"))]
impl<T: Seek + ?Sized> Seek for &mut T {
    fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
        (**self).seek(pos)
    }
}

pub(crate) fn read_some(reader: &mut (impl Read + ?Sized), buf: &mut [u8]) -> Result<usize> {
    loop {
        match reader.read(buf) {
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Ok(n) if n > buf.len() => return Err(ErrorKind::InvalidData.into()),
            result => return result,
        }
    }
}

/// A physical EOF is an archive/size error. An error returned by the transport keeps its original details.
pub(crate) enum ReadFailure {
    Eof,
    Io(Error),
}
impl ReadFailure {
    pub(crate) fn kind(&self) -> ErrorKind {
        match self {
            Self::Eof => ErrorKind::UnexpectedEof,
            Self::Io(err) => err.kind(),
        }
    }
}

pub(crate) fn read_required(
    reader: &mut (impl Read + ?Sized),
    buf: &mut [u8],
) -> core::result::Result<usize, ReadFailure> {
    match read_some(reader, buf) {
        Ok(0) => Err(ReadFailure::Eof),
        Ok(n) => Ok(n),
        Err(err) => Err(ReadFailure::Io(err)),
    }
}

pub(crate) fn fill(reader: &mut (impl Read + ?Sized), mut buf: &mut [u8]) -> core::result::Result<(), ReadFailure> {
    while !buf.is_empty() {
        let count = read_required(reader, buf)?;
        buf = &mut buf[count..];
    }
    Ok(())
}

/// Fills the complete buffer, retrying interruptions.
///
/// # Errors
/// Returns the reader error, or `UnexpectedEof` if the stream ends early.
pub fn read_exact(reader: &mut (impl Read + ?Sized), buf: &mut [u8]) -> Result<()> {
    fill(reader, buf).map_err(|err| match err {
        ReadFailure::Eof => ErrorKind::UnexpectedEof.into(),
        ReadFailure::Io(err) => err,
    })
}

/// Writes the complete buffer, retrying interruptions.
///
/// # Errors
/// Returns the writer error, or `WriteZero` if it stops accepting bytes.
pub fn write_all(writer: &mut (impl Write + ?Sized), mut buf: &[u8]) -> Result<()> {
    while !buf.is_empty() {
        match writer.write(buf) {
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => buf = buf.get(n..).ok_or(ErrorKind::InvalidData)?,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}
