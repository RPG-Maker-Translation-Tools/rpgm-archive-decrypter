use super::{Engine, TypedArrays, copy_array};
use js_sys::{Function, Uint8Array};
use rpgmad_lib::{DecodeError, EncodeError, EntrySource};
use std::{cell::RefCell, io};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const CALLBACK_TYPES: &str = "
export type ArchiveRead = (maxBytes: number) => Uint8Array;
export type ArchiveWrite = (chunk: Uint8Array) => number;
export type ArchiveSeek = (offset: number, whence: number) => number;
export type ArchiveVisit = (path: Uint8Array, size: number) => ArchiveWrite | null;
";

/// Entry metadata and a synchronous payload reader positioned at byte zero.
#[wasm_bindgen]
pub struct StreamEntry {
    path: Vec<u8>,
    size: u32,
    read: Function,
}

#[wasm_bindgen]
impl StreamEntry {
    /// Copies the raw path. Each call to read must return at most the requested number of bytes.
    ///
    /// # Errors
    /// Throws for an invalid path array or a size outside the archive's unsigned 32-bit range.
    #[wasm_bindgen(constructor)]
    pub fn new(
        path: &Uint8Array,
        size: f64,
        #[wasm_bindgen(unchecked_param_type = "ArchiveRead")] read: Function,
    ) -> Result<Self, JsError> {
        if !(0.0..=f64::from(u32::MAX)).contains(&size) || size.fract() != 0.0 {
            return Err(JsError::new("Entry size must be an unsigned 32-bit integer"));
        }
        if !read.is_function() {
            return Err(JsError::new("Expected an entry read callback"));
        }
        let too_large = || JsError::new("Entry path is too large");
        let (path, len) = TypedArrays::new()?.view(path, too_large)?;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(Self {
            path: copy_array(&path, len, too_large)?,
            size: size as u32,
            read,
        })
    }
}

// The core's io::Error must be Send + Sync; JS exceptions stay on this synchronous call's stack.
struct Callbacks {
    arrays: TypedArrays,
    exception: RefCell<Option<JsValue>>,
}
impl Callbacks {
    fn new() -> Result<Self, JsError> {
        Ok(Self {
            arrays: TypedArrays::new()?,
            exception: RefCell::new(None),
        })
    }
    fn failed(&self, exception: JsValue) -> io::Error {
        self.exception.replace(Some(exception));
        io::ErrorKind::Other.into()
    }
    fn transport_error(&self, err: &io::Error) -> JsValue {
        self.exception
            .borrow()
            .clone()
            .unwrap_or_else(|| JsError::new(&err.to_string()).into())
    }
    fn bytes(&self, data: &[u8]) -> Result<Uint8Array, JsError> {
        let array = self.arrays.allocate(u32::try_from(data.len())?)?;
        array.copy_from(data);
        Ok(array)
    }
}

struct Callback<'a> {
    function: &'a Function,
    state: &'a Callbacks,
}
impl io::Read for Callback<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let limit = u32::try_from(buf.len()).unwrap_or(u32::MAX).min(8192);
        let value = self
            .function
            .call1(&JsValue::UNDEFINED, &JsValue::from(limit))
            .map_err(|err| self.state.failed(err))?;
        // view checks the intrinsic typed-array tag and constructs a plain view, including for cross-realm inputs.
        let (array, len) = self
            .state
            .arrays
            .view(value.unchecked_ref(), || JsError::new("Read result too large"))
            .map_err(|err| self.state.failed(err.into()))?;
        let dst = buf[..limit as usize]
            .get_mut(..len as usize)
            .ok_or_else(|| self.state.failed(JsError::new("Read exceeded requested size").into()))?;
        array.copy_to(dst);
        Ok(dst.len())
    }
}
impl io::Write for Callback<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let bytes = self.state.bytes(buf).map_err(|err| self.state.failed(err.into()))?;
        let offered = f64::from(bytes.length());
        let value = self
            .function
            .call1(&JsValue::UNDEFINED, bytes.as_ref())
            .map_err(|err| self.state.failed(err))?;
        let count = value
            .as_f64()
            .filter(|n| n.fract() == 0.0 && (0.0..=offered).contains(n))
            .ok_or_else(|| {
                self.state
                    .failed(JsError::new("Write must return a valid byte count").into())
            })?;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(count as usize)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct SeekCallback<'a> {
    transfer: &'a Function,
    seek: &'a Function,
    state: &'a Callbacks,
}
impl io::Read for SeekCallback<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Callback {
            function: self.transfer,
            state: self.state,
        }
        .read(buf)
    }
}
impl io::Write for SeekCallback<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Callback {
            function: self.transfer,
            state: self.state,
        }
        .write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl io::Seek for SeekCallback<'_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        const MAX_SAFE: u64 = (1u64 << 53) - 1;
        const MAX_SAFE_F64: f64 = 9_007_199_254_740_991.0;
        let (offset, whence) = match pos {
            io::SeekFrom::Start(n) => {
                if n > MAX_SAFE {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                #[allow(clippy::cast_precision_loss)]
                (n as f64, 0u32)
            }
            io::SeekFrom::Current(n) => {
                if n.unsigned_abs() > MAX_SAFE {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                #[allow(clippy::cast_precision_loss)]
                (n as f64, 1u32)
            }
            io::SeekFrom::End(n) => {
                if n.unsigned_abs() > MAX_SAFE {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                #[allow(clippy::cast_precision_loss)]
                (n as f64, 2u32)
            }
        };
        let value = self
            .seek
            .call2(&JsValue::UNDEFINED, &JsValue::from(offset), &JsValue::from(whence))
            .map_err(|err| self.state.failed(err))?;
        let pos = value
            .as_f64()
            .filter(|n| n.fract() == 0.0 && (0.0..=MAX_SAFE_F64).contains(n))
            .ok_or_else(|| {
                self.state
                    .failed(JsError::new("Seek must return a valid byte offset").into())
            })?;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(pos as u64)
    }
}

struct Source<'a>(&'a StreamEntry, &'a Callbacks);
impl EntrySource for Source<'_> {
    fn path(&self) -> &[u8] {
        &self.0.path
    }
    fn size(&self) -> usize {
        self.0.size as usize
    }
    fn open(&self) -> io::Result<impl rpgmad_lib::io::Read> {
        Ok(Callback {
            function: &self.0.read,
            state: self.1,
        })
    }
}

/// Consumes the entries and writes encrypted archive chunks synchronously.
///
/// # Errors
/// Propagates callback exceptions and throws for invalid metadata, lengths or transfer counts.
// wasm-bindgen consumes this array of exported Rust objects at the JS boundary.
#[allow(clippy::needless_pass_by_value)]
#[wasm_bindgen(js_name = encryptArchiveStream)]
pub fn encrypt_archive_stream(
    entries: Vec<StreamEntry>,
    engine: Engine,
    #[wasm_bindgen(unchecked_param_type = "ArchiveWrite")] write: &Function,
) -> Result<(), JsValue> {
    let state = Callbacks::new()?;
    rpgmad_lib::encrypt(
        entries.iter().map(|entry| Source(entry, &state)),
        engine.into(),
        &mut Callback {
            function: write,
            state: &state,
        },
    )
    .map_err(|err| match err {
        EncodeError::Archive(err) => JsError::new(&err.to_string()).into(),
        EncodeError::Io(err) => state.transport_error(&err),
    })
}

/// Reads encrypted chunks synchronously. The visitor returns a plaintext writer or null to skip an entry.
///
/// # Errors
/// Propagates callback exceptions and throws for invalid archives or callback results.
#[wasm_bindgen(js_name = decryptArchiveStream)]
pub fn decrypt_archive_stream(
    #[wasm_bindgen(unchecked_param_type = "ArchiveRead")] read: &Function,
    #[wasm_bindgen(unchecked_param_type = "ArchiveVisit")] visit: &Function,
) -> Result<(), JsValue> {
    let state = Callbacks::new()?;
    rpgmad_lib::decrypt_alloc(
        &mut Callback {
            function: read,
            state: &state,
        },
        |path, size, reader| {
            let path = state.bytes(path)?;
            let write = visit.call2(&JsValue::UNDEFINED, path.as_ref(), &size.into())?;
            if write.is_null() {
                return Ok(());
            }
            let write = write
                .dyn_ref::<Function>()
                .ok_or_else(|| JsError::new("Entry visitor must return a writer or null"))?;
            io::copy(
                reader,
                &mut Callback {
                    function: write,
                    state: &state,
                },
            )
            .map_err(|err| state.transport_error(&err))?;
            Ok::<_, JsValue>(())
        },
    )
    .map_err(|err| match err {
        DecodeError::Visitor(err) => err,
        DecodeError::Archive(err) => JsError::new(&err.to_string()).into(),
        DecodeError::Io(err) => state.transport_error(&err),
        DecodeError::WorkspaceTooSmall => JsError::new("Insufficient archive metadata workspace").into(),
    })
}

/// Consumes the entries and writes encrypted archive chunks synchronously to a seekable destination.
///
/// # Errors
/// Propagates callback exceptions and throws for invalid metadata, lengths or transfer counts.
#[allow(clippy::needless_pass_by_value)]
#[wasm_bindgen(js_name = encryptArchiveSeek)]
pub fn encrypt_archive_seek(
    entries: Vec<StreamEntry>,
    engine: Engine,
    #[wasm_bindgen(unchecked_param_type = "ArchiveWrite")] write: &Function,
    #[wasm_bindgen(unchecked_param_type = "ArchiveSeek")] seek: &Function,
) -> Result<(), JsValue> {
    let state = Callbacks::new()?;
    rpgmad_lib::encrypt_seek(
        entries.iter().map(|entry| Source(entry, &state)),
        engine.into(),
        &mut SeekCallback {
            transfer: write,
            seek,
            state: &state,
        },
    )
    .map_err(|err| match err {
        EncodeError::Archive(err) => JsError::new(&err.to_string()).into(),
        EncodeError::Io(err) => state.transport_error(&err),
    })
}

/// Reads encrypted chunks synchronously from a seekable source without recording VX Ace entries up-front.
///
/// # Errors
/// Propagates callback exceptions and throws for invalid archives or callback results.
#[wasm_bindgen(js_name = decryptArchiveSeek)]
pub fn decrypt_archive_seek(
    #[wasm_bindgen(unchecked_param_type = "ArchiveRead")] read: &Function,
    #[wasm_bindgen(unchecked_param_type = "ArchiveSeek")] seek: &Function,
    #[wasm_bindgen(unchecked_param_type = "ArchiveVisit")] visit: &Function,
) -> Result<(), JsValue> {
    let state = Callbacks::new()?;
    rpgmad_lib::decrypt_seek_alloc(
        &mut SeekCallback {
            transfer: read,
            seek,
            state: &state,
        },
        |path, size, reader| {
            let path = state.bytes(path)?;
            let write = visit.call2(&JsValue::UNDEFINED, path.as_ref(), &size.into())?;
            if write.is_null() {
                return Ok(());
            }
            let write = write
                .dyn_ref::<Function>()
                .ok_or_else(|| JsError::new("Entry visitor must return a writer or null"))?;
            io::copy(
                reader,
                &mut Callback {
                    function: write,
                    state: &state,
                },
            )
            .map_err(|err| state.transport_error(&err))?;
            Ok::<_, JsValue>(())
        },
    )
    .map_err(|err| match err {
        DecodeError::Visitor(err) => err,
        DecodeError::Archive(err) => JsError::new(&err.to_string()).into(),
        DecodeError::Io(err) => state.transport_error(&err),
        DecodeError::WorkspaceTooSmall => JsError::new("Insufficient archive metadata workspace").into(),
    })
}
