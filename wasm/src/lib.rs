//! `encryptArchive` consumes the supplied entries.
//!
//! ```js
//! const entries = api.decryptArchive(bytes);
//! const packed = api.encryptArchive(entries, api.Engine.Vxace);
//! ```
#![allow(clippy::float_cmp, clippy::missing_const_for_fn, clippy::needless_pass_by_value)]

use js_sys::Uint8Array;
use rpgmad_lib::{ArchiveEntry as InnerArchiveEntry, Engine as InnerEngine};
use std::{collections::TryReserveError, io};
use wasm_bindgen::prelude::*;

mod stream;
pub use stream::{StreamEntry, decrypt_archive_seek, decrypt_archive_stream, encrypt_archive_stream};

mod engine {
    use wasm_bindgen::prelude::*;

    /// Target/source RPG Maker engine of an archive.
    #[wasm_bindgen]
    #[derive(Clone, Copy, Eq, PartialEq)]
    pub enum Engine {
        /// RPG Maker XP / VX (`.rgssad` / `.rgss2a`).
        Older = 1,
        /// RPG Maker VX Ace (`.rgss3a`).
        Vxace = 3,
    }
}

pub use engine::Engine;

impl From<Engine> for InnerEngine {
    fn from(engine: Engine) -> Self {
        match engine {
            Engine::Older => Self::Older,
            Engine::Vxace => Self::Vxace,
        }
    }
}

impl From<InnerEngine> for Engine {
    fn from(engine: InnerEngine) -> Self {
        match engine {
            InnerEngine::Older => Self::Older,
            InnerEngine::Vxace => Self::Vxace,
        }
    }
}

/// Returns the engine for a file extension such as `rgss3a` (case-insensitive), or `undefined` if it isn't one.
#[wasm_bindgen(js_name = engineFromExtension)]
#[must_use]
pub fn engine_from_extension(extension: &str) -> Option<Engine> {
    InnerEngine::from_extension(extension).map(Engine::from)
}

/// Checks the syntax of `path`, see `ArchiveEntry::path_components`.
/// The caller must handle filesystem links, path length limits and collisions.
///
/// `path` must be UTF-8. Decode Shift JIS names first: the byte `\` (0x5C) can end a Shift JIS character.
#[must_use]
pub fn is_safe_entry_path(path: &[u8]) -> bool {
    InnerArchiveEntry { path, data: &[] }.path_components().is_some()
}

/// Checks the syntax of a JavaScript `Uint8Array` path.
#[wasm_bindgen(js_name = isSafeEntryPath)]
#[must_use]
pub fn is_safe_entry_path_js(path: &Uint8Array) -> bool {
    copy_array(path).is_ok_and(|path| is_safe_entry_path(&path))
}

/// A single file of an archive.
///
/// `path` and `data` are ordinary `Uint8Array`s owned by JS: reading them from JS doesn't copy anything.
#[wasm_bindgen(getter_with_clone)]
pub struct ArchiveEntry {
    pub path: Uint8Array,
    pub data: Uint8Array,
}

#[wasm_bindgen]
impl ArchiveEntry {
    /// Creates an entry to pass to `encryptArchive`.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new(path: Uint8Array, data: Uint8Array) -> Self {
        Self { path, data }
    }
}

fn copy_array(array: &Uint8Array) -> Result<Vec<u8>, TryReserveError> {
    let size = array.length() as usize;
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(size)?;
    array.copy_to_uninit(&mut buffer.spare_capacity_mut()[..size]);
    // SAFETY: the copy initialized all `size` reserved bytes, as it panics on a length mismatch.
    unsafe { buffer.set_len(size) };
    Ok(buffer)
}

struct ArrayStream<'a> {
    array: &'a Uint8Array,
    pos: u32,
}

impl io::Read for ArrayStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = self
            .array
            .length()
            .saturating_sub(self.pos)
            .min(u32::try_from(buf.len()).unwrap_or(u32::MAX));
        if len != 0 {
            let end = self.pos + len;
            self.array.subarray(self.pos, end).copy_to(&mut buf[..len as usize]);
            self.pos = end;
        }
        Ok(len as usize)
    }
}

impl io::Write for ArrayStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let end = self
            .pos
            .checked_add(u32::try_from(buf.len()).map_err(|_| io::ErrorKind::WriteZero)?)
            .filter(|&end| end <= self.array.length())
            .ok_or(io::ErrorKind::WriteZero)?;
        if !buf.is_empty() {
            self.array.subarray(self.pos, end).copy_from(buf);
            self.pos = end;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Source {
    path: Vec<u8>,
    data: Uint8Array,
    size: u32,
}

impl rpgmad_lib::EntrySource for Source {
    fn path(&self) -> &[u8] {
        &self.path
    }
    fn size(&self) -> usize {
        self.size as usize
    }
    fn open(&self) -> io::Result<impl rpgmad_lib::io::Read> {
        Ok(ArrayStream {
            array: &self.data,
            pos: 0,
        })
    }
}

/// Streams archive contents into independent JavaScript arrays.
///
/// # Errors
/// Throws on invalid input, a malformed archive or insufficient storage.
#[wasm_bindgen(js_name = decryptArchive)]
pub fn decrypt_archive(archive: &Uint8Array) -> Result<Vec<ArchiveEntry>, JsError> {
    let length = archive.length();
    let mut entries = Vec::new();
    let result = rpgmad_lib::decrypt_alloc(&mut ArrayStream { array: archive, pos: 0 }, |name, size, reader| {
        // Draining this impossible payload reports the archive's truncation offset.
        if size > length {
            return Ok(());
        }
        let data = Uint8Array::new_with_length(size);
        io::copy(reader, &mut ArrayStream { array: &data, pos: 0 })?;
        let path = Uint8Array::from(name);
        entries.try_reserve(1)?;
        entries.push(ArchiveEntry { path, data });
        Ok::<_, JsError>(())
    });
    result.map_err(|err| match err {
        rpgmad_lib::DecodeError::Visitor(err) => err,
        rpgmad_lib::DecodeError::Archive(err) => JsError::new(&err.to_string()),
        rpgmad_lib::DecodeError::Io(err) => JsError::new(&err.to_string()),
        rpgmad_lib::DecodeError::WorkspaceTooSmall => JsError::new("Insufficient archive metadata workspace"),
    })?;
    Ok(entries)
}

/// Streams the entries into a newly allocated JavaScript archive.
///
/// # Errors
/// Throws on invalid entry arrays, format limits or insufficient storage.
#[wasm_bindgen(js_name = encryptArchive)]
pub fn encrypt_archive(entries: Vec<ArchiveEntry>, engine: Engine) -> Result<Uint8Array, JsError> {
    let engine = InnerEngine::from(engine);
    let too_large = || JsError::new("Archive is too large for wasm memory");
    let mut sources = Vec::new();
    sources.try_reserve_exact(entries.len())?;
    for entry in entries {
        sources.push(Source {
            path: copy_array(&entry.path)?,
            size: entry.data.length(),
            data: entry.data,
        });
    }
    let size = rpgmad_lib::archive_size(engine, sources.iter().map(|e| (e.path.len(), e.size as usize)))?;
    if size > i32::MAX as u32 {
        return Err(too_large());
    }
    let archive = Uint8Array::new_with_length(size);
    rpgmad_lib::encrypt(
        &sources,
        engine,
        &mut ArrayStream {
            array: &archive,
            pos: 0,
        },
    )?;
    Ok(archive)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{Engine, engine_from_extension};

    #[test]
    fn maps_archive_extensions_to_binding_engines() {
        assert!(matches!(engine_from_extension("RGSS2A"), Some(Engine::Older)));
        assert!(matches!(engine_from_extension("rgss3a"), Some(Engine::Vxace)));
        assert!(engine_from_extension("zip").is_none());
    }
}
