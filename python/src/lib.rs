//! Iterate over decrypted entries and pack selected files into a new archive.
//!
//! ```python
//! import rpgmard
//! entries = rpgmard.decrypt_in_place(bytearray(data))
//! output = rpgmard.encrypt_to_bytes(list(entries), rpgmard.Engine.Vxace)
//! ```
#![allow(clippy::needless_pass_by_value)]

use pyo3::{
    exceptions::{PyException, PyValueError},
    prelude::*,
    pybacked::PyBackedBytes,
    types::{PyByteArray, PyBytes, PyList},
};
use rpgmad_lib::{self as core, io};
use std::{cell::RefCell, io::Read};

pyo3::create_exception!(_native, ExtractError, PyException);
pyo3::create_exception!(_native, EncryptError, PyException);
pyo3::create_exception!(_native, DecodeError, PyException);
pyo3::create_exception!(_native, EncodeError, PyException);

fn extract_error(py: Python<'_>, err: core::ExtractError) -> PyErr {
    let exception = ExtractError::new_err(err.to_string());
    let value = exception.value(py);
    let (kind, field) = match err {
        core::ExtractError::InvalidHeader(header) => {
            ("InvalidHeader", Some(("header", PyBytes::new(py, &header).into_any())))
        }
        core::ExtractError::InvalidEngine(engine) => (
            "InvalidEngine",
            Some(("engine", engine.into_pyobject(py).unwrap().into_any())),
        ),
        core::ExtractError::Truncated { offset } => (
            "Truncated",
            Some(("offset", offset.into_pyobject(py).unwrap().into_any())),
        ),
        core::ExtractError::Corrupt { offset } => (
            "Corrupt",
            Some(("offset", offset.into_pyobject(py).unwrap().into_any())),
        ),
        core::ExtractError::TooManyEntries => ("TooManyEntries", None),
        _ => ("Unknown", None),
    };
    let _ = value.setattr("kind", kind);
    if let Some((name, field)) = field {
        let _ = value.setattr(name, field);
    }
    exception
}

fn encrypt_error(py: Python<'_>, err: core::EncryptError) -> PyErr {
    let exception = EncryptError::new_err(err.to_string());
    let _ = exception.value(py).setattr("kind", format!("{err:?}"));
    exception
}

fn wrapped(py: Python<'_>, cause: PyErr, decode: bool) -> PyErr {
    let err = if decode {
        let err = DecodeError::new_err(cause.to_string());
        let _ = err.value(py).setattr("kind", "Archive");
        err
    } else {
        EncodeError::new_err(cause.to_string())
    };
    err.set_cause(py, Some(cause));
    err
}

struct Transport {
    object: Py<PyAny>,
    failure: Py<PyAny>,
    close_on_drop: bool,
}
impl Drop for Transport {
    fn drop(&mut self) {
        if self.close_on_drop {
            Python::attach(|py| {
                let _ = self.object.bind(py).call_method0("close");
            });
        }
    }
}
fn record_failure(py: Python<'_>, failure: &Py<PyAny>, err: PyErr) -> io::Error {
    if err.is_instance_of::<pyo3::exceptions::PyInterruptedError>(py) {
        return io::ErrorKind::Interrupted.into();
    }
    let _ = failure.bind(py).call_method1("append", (err.value(py),));
    io::ErrorKind::Other.into()
}
impl Transport {
    fn failed(&self, py: Python<'_>, err: PyErr) -> io::Error {
        record_failure(py, &self.failure, err)
    }
}
impl io::Read for Transport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        Python::attach(|py| {
            let result = (|| {
                let value = self.object.bind(py).call_method1("read", (buffer.len(),))?;
                let bytes = value.cast::<PyBytes>()?;
                let bytes = bytes.as_bytes();
                if bytes.len() > buffer.len() {
                    return Err(PyValueError::new_err("read returned too many bytes"));
                }
                buffer[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            })();
            result.map_err(|err| self.failed(py, err))
        })
    }
}
impl io::Write for Transport {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Python::attach(|py| {
            let result = (|| {
                let count: usize = self
                    .object
                    .bind(py)
                    .call_method1("write", (PyBytes::new(py, buffer),))?
                    .extract()?;
                if count > buffer.len() {
                    return Err(PyValueError::new_err("write returned too large a count"));
                }
                Ok(count)
            })();
            result.map_err(|err| self.failed(py, err))
        })
    }
}
impl io::Seek for Transport {
    fn seek(&mut self, position: io::SeekFrom) -> io::Result<u64> {
        Python::attach(|py| {
            let (offset, whence): (i128, u8) = match position {
                io::SeekFrom::Start(offset) => (offset.into(), 0),
                io::SeekFrom::Current(offset) => (offset.into(), 1),
                io::SeekFrom::End(offset) => (offset.into(), 2),
            };
            self.object
                .bind(py)
                .call_method1("seek", (offset, whence))
                .and_then(|value| value.extract())
                .map_err(|err| self.failed(py, err))
        })
    }
}

#[pyclass(unsendable)]
struct Payload {
    reader: RefCell<Option<*mut (dyn Read + 'static)>>,
}

#[pymethods]
impl Payload {
    fn read<'py>(&self, py: Python<'py>, count: usize) -> PyResult<Bound<'py, PyBytes>> {
        let mut slot = self
            .reader
            .try_borrow_mut()
            .map_err(|_| PyValueError::new_err("recursive payload read"))?;
        let pointer = slot
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("payload is closed"))?;
        let mut bytes = vec![0; count.min(65536)];
        // SAFETY: the synchronous visitor owns this reader until Invalidate drops; the unsendable class
        // checks the creator thread and the RefCell excludes recursive access while Python I/O runs.
        let count = unsafe { (&mut **pointer).read(&mut bytes) }?;
        Ok(PyBytes::new(py, &bytes[..count]))
    }
}

struct Invalidate<'py>(Bound<'py, Payload>);
impl Drop for Invalidate<'_> {
    fn drop(&mut self) {
        self.0.borrow().reader.replace(None);
    }
}

#[pyclass]
struct Workspace {
    paths: Vec<u8>,
    records: Vec<core::Record>,
}
#[pymethods]
impl Workspace {
    #[new]
    fn new(path_capacity: usize, record_capacity: usize) -> PyResult<Self> {
        let mut paths = Vec::new();
        let mut records = Vec::new();
        paths
            .try_reserve_exact(path_capacity)
            .map_err(|_| pyo3::exceptions::PyMemoryError::new_err("workspace allocation failed"))?;
        records
            .try_reserve_exact(record_capacity)
            .map_err(|_| pyo3::exceptions::PyMemoryError::new_err("workspace allocation failed"))?;
        paths.resize(path_capacity, 0);
        records.resize(record_capacity, core::Record::default());
        Ok(Self { paths, records })
    }
}

fn transport_error(failure: &Bound<'_, PyList>, err: io::Error) -> PyErr {
    failure.get_item(0).map_or_else(|_| err.into(), PyErr::from_value)
}

#[pyfunction]
#[pyo3(signature = (reader, visitor, seekable, workspace=None))]
#[allow(clippy::transmute_ptr_to_ptr)]
fn decrypt(
    py: Python<'_>,
    reader: Py<PyAny>,
    visitor: Py<PyAny>,
    seekable: bool,
    mut workspace: Option<PyRefMut<'_, Workspace>>,
) -> PyResult<()> {
    let failure = PyList::empty(py);
    let mut reader = Transport {
        object: reader,
        failure: failure.clone().into_any().unbind(),
        close_on_drop: false,
    };
    let visit = |path: &[u8], size, payload: &mut core::Payload<'_, Transport>| {
        let pointer: *mut (dyn Read + '_) = payload;
        // SAFETY: Invalidate clears the erased pointer on success, exception and unwind before payload expires.
        let pointer = unsafe { std::mem::transmute::<*mut dyn Read, *mut (dyn Read + 'static)>(pointer) };
        let handle = Bound::new(
            py,
            Payload {
                reader: RefCell::new(Some(pointer)),
            },
        )?;
        let _invalidate = Invalidate(handle.clone());
        visitor.bind(py).call1((PyBytes::new(py, path), size, handle))?;
        Ok::<_, PyErr>(())
    };
    let result = match (seekable, workspace.as_mut()) {
        (false, None) => core::decrypt_alloc(&mut reader, visit),
        (true, None) => core::decrypt_seek_alloc(&mut reader, visit),
        (false, Some(workspace)) => {
            let Workspace { paths, records } = &mut **workspace;
            core::decrypt(&mut reader, paths, records, visit)
        }
        (true, Some(workspace)) => core::decrypt_seek(&mut reader, &mut workspace.paths, visit),
    };
    result.map_err(|err| match err {
        core::DecodeError::Visitor(err) => err,
        core::DecodeError::Io(err) => transport_error(&failure, err),
        core::DecodeError::Archive(err) => wrapped(py, extract_error(py, err), true),
        core::DecodeError::WorkspaceTooSmall => {
            let err = DecodeError::new_err("insufficient metadata workspace");
            let _ = err.value(py).setattr("kind", "WorkspaceTooSmall");
            err
        }
    })
}

struct Source {
    path: Vec<u8>,
    size: usize,
    opener: Py<PyAny>,
    failure: Py<PyAny>,
}
impl core::EntrySource for Source {
    fn path(&self) -> &[u8] {
        &self.path
    }
    fn size(&self) -> usize {
        self.size
    }
    fn open(&self) -> io::Result<impl io::Read> {
        Python::attach(|py| {
            self.opener
                .bind(py)
                .call0()
                .map(|object| Transport {
                    object: object.unbind(),
                    failure: self.failure.clone_ref(py),
                    close_on_drop: true,
                })
                .map_err(|err| record_failure(py, &self.failure, err))
        })
    }
}

fn engine(value: u8) -> PyResult<core::Engine> {
    match value {
        1 => Ok(core::Engine::Older),
        3 => Ok(core::Engine::Vxace),
        _ => Err(PyValueError::new_err("engine must be 1 or 3")),
    }
}

#[pyfunction]
fn encrypt(py: Python<'_>, entries: Vec<(Vec<u8>, usize, Py<PyAny>)>, eng: u8, writer: Py<PyAny>) -> PyResult<()> {
    let eng = engine(eng)?;
    let failure = PyList::empty(py);
    let sources: Vec<_> = entries
        .into_iter()
        .map(|(path, size, opener)| Source {
            path,
            size,
            opener,
            failure: failure.clone().into_any().unbind(),
        })
        .collect();
    let mut writer = Transport {
        object: writer,
        failure: failure.clone().into_any().unbind(),
        close_on_drop: false,
    };
    core::encrypt(&sources, eng, &mut writer).map_err(|err| match err {
        core::EncodeError::Archive(err) => wrapped(py, encrypt_error(py, err), false),
        core::EncodeError::Io(err) => transport_error(&failure, err),
    })
}

/// Borrows `bytes` objects instead of copying them.
type MemoryEntries = Vec<(PyBackedBytes, PyBackedBytes)>;
fn borrowed(entries: &MemoryEntries) -> impl Iterator<Item = core::ArchiveEntry<'_>> + Clone {
    entries.iter().map(|(path, data)| core::ArchiveEntry { path, data })
}

#[pyfunction]
fn encrypt_into(
    py: Python<'_>,
    entries: MemoryEntries,
    eng: u8,
    buffer: &Bound<'_, PyByteArray>,
    key: u32,
) -> PyResult<usize> {
    let eng = engine(eng)?;
    // SAFETY: GIL held, no Python callbacks or API calls until the exclusive bytearray slice expires.
    let result = core::encrypt_with_key(
        borrowed(&entries),
        eng,
        unsafe { &mut *(std::ptr::from_mut(buffer.as_bytes_mut()) as *mut [std::mem::MaybeUninit<u8>]) },
        key,
    )
    .map(|bytes| bytes.len());
    result.map_err(|err| encrypt_error(py, err))
}

#[pyfunction]
fn encrypt_to_bytes(py: Python<'_>, entries: MemoryEntries, eng: u8, key: u32) -> PyResult<Bound<'_, PyBytes>> {
    let eng = engine(eng)?;
    let size = core::archive_size(eng, entries.iter().map(|(path, data)| (path.len(), data.len())))
        .map_err(|err| encrypt_error(py, err))?;
    PyBytes::new_with(py, size as usize, |buffer| {
        // SAFETY: MaybeUninit<u8> has u8's layout and the encoder only writes initialized bytes.
        let buffer = unsafe { &mut *(std::ptr::from_mut(buffer) as *mut [std::mem::MaybeUninit<u8>]) };
        core::encrypt_with_key(borrowed(&entries), eng, buffer, key)
            .map(drop)
            .map_err(|err| encrypt_error(py, err))
    })
}

#[pyfunction]
fn decrypt_in_place(py: Python<'_>, buffer: &Bound<'_, PyByteArray>) -> PyResult<Vec<(usize, usize, usize, usize)>> {
    // SAFETY: GIL held, no callbacks or Python API calls while the mutable slice and core iterator exist.
    let bytes = unsafe { buffer.as_bytes_mut() };
    let base = bytes.as_ptr() as usize;
    let result = core::decrypt_in_place(bytes).map(|entries| {
        entries
            .map(|entry| {
                (
                    entry.path.as_ptr() as usize - base,
                    entry.path.len(),
                    entry.data.as_ptr() as usize - base,
                    entry.data.len(),
                )
            })
            .collect()
    });
    result.map_err(|err| extract_error(py, err))
}

#[pyfunction]
fn archive_size(py: Python<'_>, eng: u8, lengths: Vec<(usize, usize)>) -> PyResult<u32> {
    core::archive_size(engine(eng)?, lengths.into_iter()).map_err(|err| encrypt_error(py, err))
}
#[pyfunction]
fn encrypted_buffer_size(lengths: Vec<(usize, usize)>, eng: u8) -> PyResult<usize> {
    let eng = engine(eng)?;
    Ok(core::archive_size(eng, lengths.into_iter())
        .ok()
        .and_then(|size| usize::try_from(size).ok())
        .filter(|&size| isize::try_from(size).is_ok())
        .unwrap_or(usize::MAX))
}
#[pyfunction]
fn path_components(path: &[u8]) -> Option<Vec<Vec<u8>>> {
    core::ArchiveEntry { path, data: &[] }
        .path_components()
        .map(|parts| parts.map(<[u8]>::to_vec).collect())
}
#[pyfunction]
fn engine_from_extension(extension: &str) -> Option<u8> {
    core::Engine::from_extension(extension).map(|engine| engine as u8)
}

#[pymodule(name = "_native", gil_used = true)]
fn native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Workspace>()?;
    module.add_class::<Payload>()?;
    let py = module.py();
    module.add("ExtractError", py.get_type::<ExtractError>())?;
    module.add("EncryptError", py.get_type::<EncryptError>())?;
    module.add("DecodeError", py.get_type::<DecodeError>())?;
    module.add("EncodeError", py.get_type::<EncodeError>())?;
    module.add_function(wrap_pyfunction!(decrypt, module)?)?;
    module.add_function(wrap_pyfunction!(encrypt, module)?)?;
    module.add_function(wrap_pyfunction!(encrypt_into, module)?)?;
    module.add_function(wrap_pyfunction!(encrypt_to_bytes, module)?)?;
    module.add_function(wrap_pyfunction!(decrypt_in_place, module)?)?;
    module.add_function(wrap_pyfunction!(archive_size, module)?)?;
    module.add_function(wrap_pyfunction!(encrypted_buffer_size, module)?)?;
    module.add_function(wrap_pyfunction!(path_components, module)?)?;
    module.add_function(wrap_pyfunction!(engine_from_extension, module)?)?;
    Ok(())
}
