//! `encryptArchive` consumes the supplied entries.

use js_sys::{Array, Function, Object, Symbol, Uint8Array};
use rpgmad_lib::{ArchiveEntry as InnerArchiveEntry, Engine as InnerEngine};
use std::io;
use wasm_bindgen::prelude::*;

mod stream;
pub use stream::{StreamEntry, decrypt_archive_stream, encrypt_archive_stream};

mod engine {
    // wasm-bindgen compares the numeric discriminant exactly when decoding an enum from JS.
    #![allow(clippy::float_cmp)]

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
    // Resolved once, since it costs more than checking a path and callers check every entry.
    thread_local! {
        static ARRAYS: Option<TypedArrays> = TypedArrays::new().ok();
    }
    let too_large = || JsError::new("Entry path is too large for wasm memory");
    ARRAYS.with(|arrays| {
        arrays.as_ref().is_some_and(|arrays| {
            arrays
                .view(path, too_large)
                .and_then(|(path, size)| copy_array(&path, size, too_large))
                .is_ok_and(|path| is_safe_entry_path(&path))
        })
    })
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
    #[allow(clippy::missing_const_for_fn)]
    pub fn new(path: Uint8Array, data: Uint8Array) -> Self {
        Self { path, data }
    }

    // Overrides the generated `free`, being later in the JavaScript class. On a consumed entry both throw from inside
    // wasm, but the generated one has taken stack by then, which is never given back.
    #[wasm_bindgen(js_name = free, skip_typescript)]
    #[allow(clippy::needless_pass_by_value, clippy::unused_self, clippy::missing_const_for_fn)]
    pub fn free_js(self) {}
}

// The JavaScript calls that can throw. wasm-bindgen 0.2.130 never frees the table slot of a `catch` import's return value
// when it throws, unless that value is an `Option`: then a slot is only taken for a value that exists.
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch, js_namespace = Reflect, js_name = construct)]
    fn try_construct(constructor: &Function, arguments: &Array) -> Result<Option<Uint8Array>, JsValue>;

    #[wasm_bindgen(catch, js_namespace = Reflect, js_name = get)]
    fn try_get(target: &JsValue, key: &JsValue) -> Result<Option<JsValue>, JsValue>;

    #[wasm_bindgen(catch, js_namespace = Reflect, js_name = getOwnPropertyDescriptor)]
    fn try_get_descriptor(target: &Object, key: &JsValue) -> Result<Option<JsValue>, JsValue>;

    /// A [`Function`], redeclared because methods can only be added to a local type.
    type Getter;

    #[wasm_bindgen(catch, method, js_name = call)]
    fn try_call(getter: &Getter, this: &JsValue) -> Result<Option<JsValue>, JsValue>;
}

/// `new constructor(...arguments)`, or [`None`] if it throws.
fn construct(constructor: &Function, arguments: &Array) -> Option<Uint8Array> {
    try_construct(constructor, arguments).ok().flatten()
}

/// `Reflect.get`, where `undefined` and `null` are both `undefined`.
fn get(target: &JsValue, key: &str) -> Result<JsValue, JsValue> {
    try_get(target, &JsValue::from_str(key)).map(Option::unwrap_or_default)
}

/// `getter.call(this)`, where `undefined` and `null` are both `undefined`.
fn call(getter: &Function, this: &JsValue) -> Result<JsValue, JsValue> {
    getter
        .unchecked_ref::<Getter>()
        .try_call(this)
        .map(Option::unwrap_or_default)
}

// Resolve accessors on %TypedArray%.prototype so subclasses cannot override how we measure or slice inputs.
struct TypedArrays {
    constructor: Function,
    tag: Function,
    length: Function,
    byte_offset: Function,
    buffer: Function,
}

impl TypedArrays {
    fn new() -> Result<Self, JsError> {
        let error = |_| JsError::new("Could not access built-in typed-array operations");
        let constructor = get(&js_sys::global(), "Uint8Array")
            .and_then(JsCast::dyn_into::<Function>)
            .map_err(error)?;
        // Not taken from a new array: a constructor that throws here would skip Rust's destructors.
        let prototype = get(&constructor, "prototype")
            .and_then(JsCast::dyn_into::<Object>)
            .map_err(error)?;
        let prototype = Object::get_prototype_of(prototype.as_ref());
        let getter = |key: &JsValue| {
            let property = try_get_descriptor(&prototype, key)?.unwrap_or_default();
            get(&property, "get")?.dyn_into::<Function>()
        };
        Ok(Self {
            constructor,
            tag: getter(Symbol::to_string_tag().as_ref()).map_err(error)?,
            length: getter(&JsValue::from_str("length")).map_err(error)?,
            byte_offset: getter(&JsValue::from_str("byteOffset")).map_err(error)?,
            buffer: getter(&JsValue::from_str("buffer")).map_err(error)?,
        })
    }

    fn view(&self, array: &Uint8Array, too_large: impl FnOnce() -> JsError) -> Result<(Uint8Array, u32), JsError> {
        let unreadable = || JsError::new("Expected a readable typed array");
        let error = |_| unreadable();
        if call(&self.tag, array).map_err(error)? != JsValue::from_str("Uint8Array") {
            return Err(JsError::new("Expected a Uint8Array"));
        }
        let length = call(&self.length, array).map_err(error)?;
        let size = length.as_f64().filter(|&size| size <= f64::from(u32::MAX));
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let size = size.ok_or_else(too_large)? as u32;
        let buffer = call(&self.buffer, array).map_err(error)?;
        let offset = call(&self.byte_offset, array).map_err(error)?;
        let view = construct(&self.constructor, &Array::of3(&buffer, &offset, &length)).ok_or_else(unreadable)?;
        Ok((view, size))
    }
}

fn copy_array(array: &Uint8Array, size: u32, too_large: impl FnOnce() -> JsError) -> Result<Vec<u8>, JsError> {
    let size = size as usize;
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(size).map_err(|_| too_large())?;
    if array.length() as usize != size {
        return Err(JsError::new("Typed array length changed while preparing the input"));
    }
    if size != 0 {
        let bytes = array.copy_to_uninit(&mut buffer.spare_capacity_mut()[..size]);
        let initialized = bytes.len();
        // SAFETY: the typed-array copy initialized exactly this prefix of the reserved storage.
        unsafe { buffer.set_len(initialized) };
    }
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

impl TypedArrays {
    fn allocate(&self, size: u32) -> Result<Uint8Array, JsError> {
        construct(&self.constructor, &Array::of1(&size.into()))
            .filter(|array| array.length() == size)
            .ok_or_else(|| JsError::new("Could not allocate archive output"))
    }
}

/// Streams archive contents into independent JavaScript arrays.
///
/// # Errors
/// Throws on invalid input, a malformed archive or insufficient storage.
#[wasm_bindgen(js_name = decryptArchive)]
pub fn decrypt_archive(archive: &Uint8Array) -> Result<Vec<ArchiveEntry>, JsError> {
    let arrays = TypedArrays::new()?;
    let (archive, length) = arrays.view(archive, || JsError::new("Archive is too large"))?;
    let mut entries = Vec::new();
    let result = rpgmad_lib::decrypt_alloc(
        &mut ArrayStream {
            array: &archive,
            pos: 0,
        },
        |name, size, reader| {
            // Draining this impossible payload reports the archive's truncation offset.
            if size > length {
                return Ok(());
            }
            let data = arrays.allocate(size)?;
            io::copy(reader, &mut ArrayStream { array: &data, pos: 0 })?;
            let path = arrays.allocate(u32::try_from(name.len())?)?;
            path.copy_from(name);
            entries.try_reserve(1)?;
            entries.push(ArchiveEntry { path, data });
            Ok::<_, JsError>(())
        },
    );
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
    let arrays = TypedArrays::new()?;
    let engine = InnerEngine::from(engine);
    let too_large = || JsError::new("Archive is too large for wasm memory");
    let mut sources = Vec::new();
    sources.try_reserve_exact(entries.len())?;
    for entry in entries {
        let (path, len) = arrays.view(&entry.path, too_large)?;
        let (data, size) = arrays.view(&entry.data, too_large)?;
        sources.push(Source {
            path: copy_array(&path, len, too_large)?,
            data,
            size,
        });
    }
    let size = rpgmad_lib::archive_size(engine, sources.iter().map(|e| (e.path.len(), e.size as usize)))?;
    if size > i32::MAX as u32 {
        return Err(too_large());
    }
    let archive = arrays.allocate(size)?;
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
