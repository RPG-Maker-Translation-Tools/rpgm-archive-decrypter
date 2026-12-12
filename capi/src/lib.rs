#![cfg_attr(not(feature = "std"), no_std)]

use core::{
    ffi::{CStr, c_char},
    mem, slice,
};
use rpgmad_lib::{ArchiveEntry as InnerArchiveEntry, EncryptError, Engine as InnerEngine, Entries, ExtractError};

mod stream;
pub use stream::*;

#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(not(feature = "std"))]
static PANIC_FN: AtomicUsize = AtomicUsize::new(0);

/// Replaces the library's panic behavior. Never returns.
pub type RpgmardPanicFn = unsafe extern "C" fn() -> !;

/// Registers the host's panic handler. Built without `std`, panics call it instead of trapping; with `std`,
/// this has no effect. Optional. Call it before any other library call.
///
/// # Safety
/// The handler must stay valid for the life of the process, must never return or unwind, and must not
/// reenter the library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rpgmard_set_panic_handler(handler: RpgmardPanicFn) {
    #[cfg(not(feature = "std"))]
    PANIC_FN.store(handler as usize, Ordering::Release);
    #[cfg(feature = "std")]
    let _ = handler;
}

// No heap types, so no_std needs only a panic handler. Doesn't link `std`, to avoid a duplicate lang item.
#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    let handler = PANIC_FN.load(Ordering::Acquire);
    if handler != 0 {
        // SAFETY: the only nonzero value stored is a `RpgmardPanicFn` cast by the setter.
        let handler: RpgmardPanicFn = unsafe { core::mem::transmute(handler) };
        // SAFETY: the host guarantees the handler never returns or unwinds.
        unsafe { handler() }
    }

    #[cfg(target_os = "none")]
    loop {
        core::hint::spin_loop();
    }

    #[cfg(not(target_os = "none"))]
    {
        unsafe extern "C" {
            fn abort() -> !;
        }
        // SAFETY: C `abort` has no preconditions.
        unsafe { abort() }
    }
}

// The prebuilt `core` refers to the unwinding personality, even though this build aborts on panic. Without it,
// neither the static nor the shared library links.
#[cfg(not(feature = "std"))]
#[unsafe(no_mangle)]
const extern "C" fn rust_eh_personality() {}

/// Target/source RPG Maker engine of an archive. Passed as a plain `uint32_t`, so out-of-range values are rejected.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum RpgmardEngine {
    /// RPG Maker XP / VX (`.rgssad` / `.rgss2a`).
    Older = 1,
    /// RPG Maker VX Ace (`.rgss3a`).
    Vxace = 3,
}

const fn parse_engine(raw: u32) -> Option<InnerEngine> {
    const OLDER: u32 = RpgmardEngine::Older as u32;
    const VXACE: u32 = RpgmardEngine::Vxace as u32;

    match raw {
        OLDER => Some(InnerEngine::Older),
        VXACE => Some(InnerEngine::Vxace),
        _ => None,
    }
}

/// Returns the `RpgmardEngine` value for a file extension such as `rgss3a` (case-insensitive), or 0 if it isn't one.
///
/// # Safety
///
/// A null `extension` returns 0. Otherwise it must be valid for reading `extension_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rpgmard_engine_from_extension(extension: *const u8, extension_len: usize) -> u32 {
    if extension.is_null() {
        return 0;
    }

    // SAFETY: caller guarantees `extension` is valid for `extension_len` reads, see `bytes`.
    let Ok(extension) = core::str::from_utf8(unsafe { bytes(extension, extension_len) }) else {
        return 0;
    };

    InnerEngine::from_extension(extension).map_or(0, |engine| engine as u32)
}

/// Returned by every fallible `rpgmard_*` function. Only `RPGMARD_STATUS_OK` is success.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub enum RpgmardStatus {
    /// Success.
    Ok = 0,
    /// The archive doesn't start with the `RGSSAD` header.
    InvalidHeader = 1,
    /// The archive's engine byte, or the `engine` argument, is neither 1 nor 3.
    InvalidEngine = 2,
    /// A pointer argument that must not be null (`out`, `decrypter`, `data`, `entries`, `out_buffer`) was null.
    NullArgument = 3,
    /// `out_buffer_len` was smaller than the size returned by `rpgmard_encrypted_buffer_size` for the same
    /// `entries`/`engine`.
    BufferTooSmall = 5,
    /// The archive ends before its header or entry table does.
    Truncated = 6,
    /// The archive's entries overlap each other or the entry table.
    Corrupt = 7,
    /// The archive is too large for the format, or there was not enough memory to build it.
    TooLarge = 8,
    /// An error this version of the C API has no code for.
    Unknown = 9,
    /// The archive has more entries than the library accepts.
    TooManyEntries = 10,
    /// A stream callback failed or returned an invalid transfer count.
    IoError = 11,
    /// Decryption requires more path bytes or VX Ace record slots.
    WorkspaceTooSmall = 12,
    /// Input metadata or a payload length changed during encryption.
    ChangedEntries = 13,
}

impl From<ExtractError> for RpgmardStatus {
    fn from(error: ExtractError) -> Self {
        match error {
            ExtractError::InvalidHeader(_) => Self::InvalidHeader,
            ExtractError::InvalidEngine(_) => Self::InvalidEngine,
            ExtractError::Truncated { .. } => Self::Truncated,
            ExtractError::Corrupt { .. } => Self::Corrupt,
            ExtractError::TooManyEntries => Self::TooManyEntries,
            _ => Self::Unknown,
        }
    }
}

impl From<EncryptError> for RpgmardStatus {
    fn from(error: EncryptError) -> Self {
        match error {
            EncryptError::TooLarge => Self::TooLarge,
            EncryptError::BufferTooSmall => Self::BufferTooSmall,
            EncryptError::ChangedEntries => Self::ChangedEntries,
            EncryptError::TooManyEntries => Self::TooManyEntries,
            _ => Self::Unknown,
        }
    }
}

/// Returns a static, NUL-terminated, human-readable description of a `RpgmardStatus` value, or of an unknown value.
#[unsafe(no_mangle)]
pub extern "C" fn rpgmard_status_message(status: u32) -> *const c_char {
    const MESSAGES: [&CStr; 14] = [
        c"Ok.",
        c"Invalid archive file header.",
        c"Invalid game engine, expected 1 for XP/VX or 3 for VX Ace.",
        c"A pointer argument that must not be null was null.",
        c"Unused status code.",
        c"The output buffer is smaller than the size rpgmard_encrypted_buffer_size returns.",
        c"The archive ends unexpectedly.",
        c"The archive's entries overlap each other or the entry table.",
        c"The archive is too large for the format, or there was not enough memory to build it.",
        c"Unknown error.",
        c"The archive has more entries than the library accepts.",
        c"Stream callback failed.",
        c"Insufficient streaming decryption workspace.",
        c"Archive entry metadata or payload length changed.",
    ];

    MESSAGES
        .get(status as usize)
        .map_or(c"Unknown status.", |message| *message)
        .as_ptr()
}

/// A single archive entry, as passed to/from the FFI boundary. `path`/`data` point to `path_len`/`data_len`
/// bytes respectively.
#[repr(C)]
pub struct RpgmardArchiveEntry {
    pub path: *const u8,
    pub path_len: usize,
    pub data: *const u8,
    pub data_len: usize,
}

/// Checks the path syntax of `path` (`path_len` bytes), see `ArchiveEntry::path_components`.
/// The caller must handle filesystem links, path length limits and collisions. A null path returns false.
///
/// `path` must be UTF-8: decode Shift JIS names first, since the byte `\` (0x5C) can end a Shift JIS character.
///
/// # Safety
///
/// `path` must be null or valid for reading `path_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rpgmard_entry_path_is_safe(path: *const u8, path_len: usize) -> bool {
    if path.is_null() {
        return false;
    }

    // SAFETY: caller guarantees `path` is valid for `path_len` reads, see `bytes`.
    let path = unsafe { bytes(path, path_len) };

    InnerArchiveEntry { path, data: &[] }.path_components().is_some()
}

type DecrypterState = Option<Entries<'static>>;

/// Decrypter state. Caller-owned storage, no heap. Init with `rpgmard_decrypter_init`. No free function: the storage
/// just goes out of scope. Contents are private.
///
/// Keep an active decrypter in one place and access it from only one thread at a time. Do not copy or move it after
/// starting an archive.
#[repr(C)]
pub struct RpgmardDecrypter {
    storage: [u64; 8],
}

const _: () = {
    assert!(mem::size_of::<DecrypterState>() <= mem::size_of::<RpgmardDecrypter>());
    assert!(mem::align_of::<DecrypterState>() <= mem::align_of::<RpgmardDecrypter>());
};

impl RpgmardDecrypter {
    /// # Safety
    /// `this` must point to a `RpgmardDecrypter` that `rpgmard_decrypter_init` initialised, and be unaliased.
    unsafe fn state<'a>(this: *mut Self) -> &'a mut DecrypterState {
        // SAFETY: the storage is large and aligned enough for `DecrypterState`, see the assertion above, and
        // `rpgmard_decrypter_init` wrote a valid one into it.
        unsafe { &mut *this.cast::<DecrypterState>() }
    }
}

/// Initializes a `Decrypter` in place. `out` must point to a `RpgmardDecrypter`.
///
/// Returns `RPGMARD_STATUS_OK` on success, or `RPGMARD_STATUS_NULL_ARGUMENT` if `out` is null.
///
/// # Safety
///
/// `out` must be null or valid for writing a `RpgmardDecrypter`.
#[unsafe(no_mangle)]
pub const unsafe extern "C" fn rpgmard_decrypter_init(out: *mut RpgmardDecrypter) -> RpgmardStatus {
    if out.is_null() {
        return RpgmardStatus::NullArgument;
    }

    // SAFETY: caller guarantees `out` is valid for writes, and the storage fits a `DecrypterState`.
    unsafe { out.cast::<DecrypterState>().write(None) };

    RpgmardStatus::Ok
}

/// Validates the archive in `data`, then `rpgmard_decrypter_next_entry` pulls entries one at a time.
///
/// `data` is decrypted in place and must stay alive and unaliased while `decrypter` is in use. Don't start the same
/// buffer twice: the second time it holds plaintext. On error, `rpgmard_decrypter_next_entry` returns `false`. A null
/// `data` returns `RPGMARD_STATUS_NULL_ARGUMENT`.
///
/// # Safety
///
/// `decrypter` must be null or point to a `RpgmardDecrypter` that `rpgmard_decrypter_init` initialised. `data` must point
/// to `data_len` initialized bytes in storage disjoint from `decrypter`. They must stay valid and unaliased until
/// `decrypter` is started again or dropped. `data_len` must be at most `isize::MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rpgmard_decrypter_start(
    decrypter: *mut RpgmardDecrypter,
    data: *mut u8,
    data_len: usize,
) -> RpgmardStatus {
    if decrypter.is_null() {
        return RpgmardStatus::NullArgument;
    }

    // SAFETY: caller guarantees `decrypter` points to a live `Decrypter` from `rpgmard_decrypter_init`.
    let state = unsafe { RpgmardDecrypter::state(decrypter) };
    // Drop the previous archive first, so that a failed call can't leave `next_entry` reading its freed buffer.
    *state = None;

    if data.is_null() {
        return RpgmardStatus::NullArgument;
    }

    // SAFETY: caller guarantees `data` points to `data_len` readable and writable, initialized bytes, and
    // that it stays alive and exclusively accessible for as long as `decrypter` is used afterwards.
    let data = unsafe { slice::from_raw_parts_mut(data, data_len) };
    // SAFETY: `Entries`' lifetime stands in for `data`'s, which the caller guarantees per this function's contract.
    let data: &'static mut [u8] = unsafe { mem::transmute(data) };

    match rpgmad_lib::decrypt_in_place(data) {
        Ok(entries) => {
            *state = Some(entries);
            RpgmardStatus::Ok
        }
        Err(error) => error.into(),
    }
}

/// Returns how many entries `rpgmard_decrypter_next_entry` will still return, or 0 if `decrypter` is null or has no
/// archive started.
///
/// # Safety
///
/// `decrypter` must be null or point to a `RpgmardDecrypter` that `rpgmard_decrypter_init` initialised.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rpgmard_decrypter_entries_left(decrypter: *mut RpgmardDecrypter) -> usize {
    if decrypter.is_null() {
        return 0;
    }

    // SAFETY: caller guarantees `decrypter` points to a live `Decrypter` from `rpgmard_decrypter_init`.
    unsafe { RpgmardDecrypter::state(decrypter) }
        .as_ref()
        .map_or(0, ExactSizeIterator::len)
}

/// Pulls the next decrypted entry out of `decrypter` into `*out_entry`.
///
/// Returns `true` and writes the entry, or `false` (leaving `*out_entry` untouched) when exhausted. The entry points
/// into the buffer given to `rpgmard_decrypter_start`.
///
/// # Safety
///
/// `decrypter` must be null or point to a `RpgmardDecrypter` that `rpgmard_decrypter_init` initialised. `out_entry` must be null
/// or valid for writing a `RpgmardArchiveEntry` in storage disjoint from both `decrypter` and its archive buffer.
/// The buffer given to `rpgmard_decrypter_start` must still be alive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rpgmard_decrypter_next_entry(
    decrypter: *mut RpgmardDecrypter,
    out_entry: *mut RpgmardArchiveEntry,
) -> bool {
    if decrypter.is_null() || out_entry.is_null() {
        return false;
    }

    // SAFETY: caller guarantees `decrypter` points to a live `Decrypter` from `rpgmard_decrypter_init`.
    let Some(entry) = unsafe { RpgmardDecrypter::state(decrypter) }
        .as_mut()
        .and_then(Iterator::next)
    else {
        return false;
    };

    // SAFETY: caller guarantees `out_entry` points to a writable `ArchiveEntry`.
    unsafe {
        out_entry.write(RpgmardArchiveEntry {
            path: entry.path.as_ptr(),
            path_len: entry.path.len(),
            data: entry.data.as_ptr(),
            data_len: entry.data.len(),
        });
    }

    true
}

/// Like `slice::from_raw_parts`, but a length of 0 may come with a null pointer, as C callers pass for empty files.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes for lifetime `'a`, unless `len` is 0.
const unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }

    // SAFETY: `len` is non-zero, so the caller guarantees `ptr` is non-null and valid for `len` bytes.
    unsafe { slice::from_raw_parts(ptr, len) }
}

/// Views `entries` as library entries, referencing the caller's own `path`/`data` buffers (no copying, no allocation).
///
/// # Safety
/// `entries` must point to `entries_len` readable, initialized `RpgmardArchiveEntry` values, each of whose
/// `path`/`data` pointers must be valid for their respective `path_len`/`data_len` for lifetime `'a`. `entries` may be
/// null if `entries_len` is 0.
unsafe fn entry_iter<'a>(
    entries: *const RpgmardArchiveEntry,
    entries_len: usize,
) -> impl Iterator<Item = InnerArchiveEntry<'a>> + Clone {
    // Rust needs a non-null pointer even for an empty slice, so an empty list doesn't touch `entries`.
    let raw_entries: &[RpgmardArchiveEntry] = if entries_len == 0 {
        &[]
    } else {
        // SAFETY: caller guarantees `entries` points to `entries_len` readable, initialized values.
        unsafe { slice::from_raw_parts(entries, entries_len) }
    };

    raw_entries.iter().map(|entry| InnerArchiveEntry {
        // SAFETY: caller guarantees `path`/`data` are valid for `path_len`/`data_len`.
        path: unsafe { bytes(entry.path, entry.path_len) },
        data: unsafe { bytes(entry.data, entry.data_len) },
    })
}

/// Returns the size, in bytes, of the encrypted archive buffer that `rpgmard_encrypt` would produce for
/// `entries`/`engine`. Use this to size the buffer passed to `rpgmard_encrypt`.
///
/// `engine` is an `RpgmardEngine` value.
///
/// Returns 0 if `engine` is invalid, or if `entries` is null and `entries_len` isn't 0. Returns `SIZE_MAX` if the archive
/// can't be written (more than 1048576 entries, 4 GiB or more, or beyond the target's maximum slice size).
/// Never allocates.
///
/// # Safety
///
/// `entries` must be null or point to `entries_len` initialized `RpgmardArchiveEntry` values, each `path`/`data` valid for
/// its length (null is fine for a length of 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rpgmard_encrypted_buffer_size(
    entries: *const RpgmardArchiveEntry,
    entries_len: usize,
    engine: u32,
) -> usize {
    let Some(engine) = parse_engine(engine) else {
        return 0;
    };

    if entries.is_null() && entries_len != 0 {
        return 0;
    }

    // SAFETY: caller guarantees `entries` upholds `entry_iter`'s safety contract for the duration of this call.
    rpgmad_lib::encrypted_buffer_size(unsafe { entry_iter(entries, entries_len) }, engine)
}

/// Writes an encrypted archive built from `entries` into `out_buffer`. Never allocates.
///
/// `out_buffer_len` must be at least the size returned by `rpgmard_encrypted_buffer_size` for the same
/// `entries`/`engine`, or the call fails with `RPGMARD_STATUS_BUFFER_TOO_SMALL`. If the archive is 4 GiB or more
/// or exceeds the target's maximum slice size, it fails with `RPGMARD_STATUS_TOO_LARGE`. More than 1048576 entries returns
/// `RPGMARD_STATUS_TOO_MANY_ENTRIES`. In both cases `out_buffer` is left untouched. A null `out_buffer` returns
/// `RPGMARD_STATUS_NULL_ARGUMENT`. The output storage may be uninitialized.
///
/// # Safety
///
/// Same as `rpgmard_encrypted_buffer_size`, plus `out_buffer` must be null or valid for writing `out_buffer_len`
/// bytes, with `out_buffer_len` at most `isize::MAX`. The output buffer must be disjoint from the entries array and
/// all of its path and data buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rpgmard_encrypt(
    entries: *const RpgmardArchiveEntry,
    entries_len: usize,
    engine: u32,
    out_buffer: *mut u8,
    out_buffer_len: usize,
) -> RpgmardStatus {
    if (entries.is_null() && entries_len != 0) || out_buffer.is_null() {
        return RpgmardStatus::NullArgument;
    }

    let Some(engine) = parse_engine(engine) else {
        return RpgmardStatus::InvalidEngine;
    };

    // SAFETY: caller guarantees `entries` upholds `entry_iter`'s safety contract for the duration of this call.
    let entries = unsafe { entry_iter(entries, entries_len) };
    // SAFETY: the buffer is writable and disjoint from the inputs, and MaybeUninit permits uninitialized bytes.
    let output = unsafe { slice::from_raw_parts_mut(out_buffer.cast(), out_buffer_len) };
    match rpgmad_lib::encrypt_uninit(entries, engine, output) {
        Ok(_) => RpgmardStatus::Ok,
        Err(error) => error.into(),
    }
}

#[cfg(all(test, feature = "std"))]
#[allow(clippy::pedantic, clippy::nursery, clippy::type_complexity)]
mod tests;
