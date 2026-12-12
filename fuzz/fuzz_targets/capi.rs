//! Drives the C ABI the way a C caller does: starts an archive, pulls its entries, and encrypts entries that point into
//! the input, in memory and through stream callbacks. The callbacks transfer short counts, and may fail or break their
//! contract by claiming more bytes than offered. Every result must match the Rust API.
#[path = "knobs.rs"]
mod knobs;

use knobs::Knobs;
use rpgmad_lib::{ArchiveEntry, Engine, decrypt_in_place, encrypt_to_vec};
use rpgmard::{
    RpgmardArchiveEntry, RpgmardDecrypter, RpgmardReader, RpgmardRecord, RpgmardSeekFrom, RpgmardSeekReader,
    RpgmardSeekWriter, RpgmardStatus, RpgmardStreamEntry, RpgmardWriter, rpgmard_decrypt_seek, rpgmard_decrypt_stream,
    rpgmard_decrypter_entries_left, rpgmard_decrypter_init, rpgmard_decrypter_next_entry, rpgmard_decrypter_start,
    rpgmard_encrypt, rpgmard_encrypt_seek, rpgmard_encrypt_stream, rpgmard_encrypted_buffer_size,
};
use std::{ffi::c_void, mem::MaybeUninit, ptr, slice};

/// Copies `len` bytes from `ptr`, which may be null or dangling when `len` is 0.
///
/// # Safety
///
/// `ptr` must be valid for `len` reads unless `len` is 0.
unsafe fn copy_bytes(ptr: *const u8, len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }

    // SAFETY: the caller guarantees `len` readable bytes at `ptr`.
    unsafe { slice::from_raw_parts(ptr, len) }.to_vec()
}

type Entries = Vec<(Vec<u8>, Vec<u8>)>;

/// Decrypts `archive` through the C ABI, returning every entry or the status that refused the archive.
fn c_decrypt(archive: &mut [u8]) -> Result<Entries, RpgmardStatus> {
    let mut decrypter = MaybeUninit::<RpgmardDecrypter>::uninit();
    let decrypter = decrypter.as_mut_ptr();

    // SAFETY: `decrypter` is writable storage that `rpgmard_decrypter_init` initialises before any other call uses it.
    // `archive` stays alive and untouched by Rust until the decrypter is no longer used.
    unsafe {
        assert!(rpgmard_decrypter_init(decrypter) == RpgmardStatus::Ok);

        let status = rpgmard_decrypter_start(decrypter, archive.as_mut_ptr(), archive.len());
        if status != RpgmardStatus::Ok {
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), 0);
            return Err(status);
        }

        let left = rpgmard_decrypter_entries_left(decrypter);
        let mut found = Vec::with_capacity(left);
        let mut out = RpgmardArchiveEntry {
            path: ptr::null(),
            path_len: 0,
            data: ptr::null(),
            data_len: 0,
        };
        while rpgmard_decrypter_next_entry(decrypter, &raw mut out) {
            found.push((copy_bytes(out.path, out.path_len), copy_bytes(out.data, out.data_len)));
        }
        assert_eq!(found.len(), left);

        Ok(found)
    }
}

/// Encrypts the input, split into entries, through the C ABI and checks the archive against `encrypt_to_vec`.
fn check_encrypt(data: &[u8]) {
    // Each chunk is an entry: its first half is the path, the rest is the data.
    let chunks: Vec<(&[u8], &[u8])> = data.chunks(9).map(|chunk| chunk.split_at(chunk.len() / 2)).collect();
    let raw: Vec<RpgmardArchiveEntry> = chunks
        .iter()
        .map(|(path, body)| RpgmardArchiveEntry {
            path: path.as_ptr(),
            path_len: path.len(),
            data: body.as_ptr(),
            data_len: body.len(),
        })
        .collect();
    let borrowed: Vec<ArchiveEntry> = chunks.iter().map(|&(path, data)| ArchiveEntry { path, data }).collect();

    for (engine, c_engine) in [(Engine::Older, 1), (Engine::Vxace, 3)] {
        // The writer only refuses over 1048576 entries or 4 GiB, which the capped input can't reach.
        let expected = encrypt_to_vec(&borrowed, engine).expect("the Rust API refused a small archive");

        // SAFETY: `raw` and the input its pointers come from stay alive for every call below.
        let size = unsafe { rpgmard_encrypted_buffer_size(raw.as_ptr(), raw.len(), c_engine) };
        let mut buffer = vec![0xAA; size];
        let status = unsafe { rpgmard_encrypt(raw.as_ptr(), raw.len(), c_engine, buffer.as_mut_ptr(), buffer.len()) };

        assert!(
            status == RpgmardStatus::Ok,
            "{engine}: C encrypt refused an archive the Rust API wrote"
        );
        assert_eq!(buffer, expected, "{engine}: C archive differs from the Rust one");

        check_encrypt_streams(&chunks, engine, c_engine, &expected);
    }
}

/// A file for the stream callbacks. Each transfer moves a count `knobs` picks, and one call may fail.
struct Stream {
    bytes: Vec<u8>,
    pos: usize,
    knobs: Knobs,
    /// The call that fails, counting from 0.
    fail_at: Option<usize>,
    calls: usize,
    failed: bool,
}

impl Stream {
    fn new(bytes: Vec<u8>, mut knobs: Knobs, may_fail: bool) -> Self {
        let fail_at = (may_fail && knobs.one_in(4)).then(|| knobs.below(64));
        Self {
            bytes,
            pos: 0,
            knobs,
            fail_at,
            calls: 0,
            failed: false,
        }
    }

    /// Whether this call fails.
    fn fails(&mut self) -> bool {
        let fails = self.fail_at == Some(self.calls);
        self.calls += 1;
        self.failed |= fails;
        fails
    }

    /// What a failing transfer of `len` bytes returns: the error value, or more than was offered.
    const fn failure(&mut self, len: usize) -> usize {
        if self.knobs.one_in(2) { usize::MAX } else { len + 1 }
    }

    /// The count for a transfer of at most `len` bytes: mostly all of them, sometimes a short count, never 0.
    fn chunk(&mut self, len: usize) -> usize {
        if len == 0 || self.knobs.one_in(2) {
            len
        } else {
            1 + self.knobs.below(len.min(17))
        }
    }

    fn reader(&mut self) -> RpgmardReader {
        RpgmardReader {
            context: ptr::from_mut(self).cast(),
            read: Some(read),
        }
    }

    fn seek_reader(&mut self) -> RpgmardSeekReader {
        RpgmardSeekReader {
            context: ptr::from_mut(self).cast(),
            read: Some(read),
            seek: Some(seek),
        }
    }
}

unsafe extern "C" fn read(context: *mut c_void, buf: *mut u8, len: usize) -> usize {
    // SAFETY: every context is a live, otherwise unused `Stream`.
    let stream = unsafe { &mut *context.cast::<Stream>() };
    if stream.fails() {
        return stream.failure(len);
    }
    let len = stream.chunk(len).min(stream.bytes.len().saturating_sub(stream.pos));
    if len != 0 {
        // SAFETY: the library offers `buf` for at least `len` bytes, and the stream holds them past `pos`.
        unsafe { ptr::copy_nonoverlapping(stream.bytes.as_ptr().add(stream.pos), buf, len) };
        stream.pos += len;
    }
    len
}

unsafe extern "C" fn write(context: *mut c_void, buf: *const u8, len: usize) -> usize {
    // SAFETY: every context is a live, otherwise unused `Stream`.
    let stream = unsafe { &mut *context.cast::<Stream>() };
    if stream.fails() {
        return stream.failure(len);
    }
    let len = stream.chunk(len);
    let end = stream.pos + len;
    if stream.bytes.len() < end {
        stream.bytes.resize(end, 0);
    }
    // SAFETY: the library offers `buf` for `len` bytes, and the stream was just grown to hold them.
    unsafe { ptr::copy_nonoverlapping(buf, stream.bytes.as_mut_ptr().add(stream.pos), len) };
    stream.pos = end;
    len
}

unsafe extern "C" fn seek(context: *mut c_void, offset: i64, whence: RpgmardSeekFrom, out: *mut u64) -> bool {
    // SAFETY: every context is a live, otherwise unused `Stream`.
    let stream = unsafe { &mut *context.cast::<Stream>() };
    if stream.fails() {
        return false;
    }
    let base = match whence {
        RpgmardSeekFrom::Start => 0,
        RpgmardSeekFrom::Current => stream.pos,
        RpgmardSeekFrom::End => stream.bytes.len(),
    };
    // Like a file, the position may pass the end but not the start.
    let Some(pos) = i64::try_from(base).ok().and_then(|base| base.checked_add(offset)) else {
        return false;
    };
    let Ok(pos) = usize::try_from(pos) else {
        return false;
    };
    stream.pos = pos;
    // SAFETY: the library passes writable storage for the new position.
    unsafe { out.write(pos as u64) };
    true
}

/// What a visit reads: the path, and the payload or a prefix of it.
struct Visits {
    knobs: Knobs,
    found: Entries,
}

unsafe extern "C" fn visit(
    context: *mut c_void,
    path: *const u8,
    path_len: usize,
    size: u32,
    reader: RpgmardReader,
) -> bool {
    // SAFETY: the context is a live `Visits`, and the library passes a readable path.
    let (visits, path) = unsafe { (&mut *context.cast::<Visits>(), copy_bytes(path, path_len)) };
    let size = size as usize;
    let want = if visits.knobs.one_in(2) {
        size
    } else {
        visits.knobs.below(size + 1)
    };
    // Grown by what arrives: a damaged archive may declare gigabytes.
    let mut data = Vec::new();
    let mut chunk = [0; 64];
    while data.len() < want {
        let len = 1 + visits.knobs.below((want - data.len()).min(chunk.len()));
        // SAFETY: the reader is the live one the library passed, and `chunk` has `len` writable bytes.
        let read = unsafe { reader.read.unwrap()(reader.context, chunk.as_mut_ptr(), len) };
        if read == usize::MAX {
            return false;
        }
        assert!(read <= len, "a payload reader returned more than it was offered");
        if read == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..read]);
    }
    assert_eq!(data.len(), want, "a payload ended before its size");
    visits.found.push((path, data));
    true
}

/// Checks a streaming decoder's `status` and visits against the Rust result.
fn check_stream(name: &str, status: RpgmardStatus, stream: &Stream, visits: &Visits, expected: &Result<Entries, u32>) {
    if stream.failed {
        assert!(
            status == RpgmardStatus::IoError,
            "{name}: a failing callback gave {}",
            status as u32
        );
        return;
    }
    match expected {
        Ok(entries) => {
            assert!(
                status == RpgmardStatus::Ok,
                "{name}: refused a valid archive with {}",
                status as u32
            );
            assert_eq!(visits.found.len(), entries.len(), "{name}: entry count");
            for ((path, data), (expected_path, expected_data)) in visits.found.iter().zip(entries) {
                assert_eq!(path, expected_path, "{name}: path");
                assert!(expected_data.starts_with(data), "{name}: payload differs");
            }
        }
        Err(_) => assert!(
            status != RpgmardStatus::Ok,
            "{name}: accepted an archive the Rust API refuses"
        ),
    }
}

/// Decrypts `data` through both stream decoders, with room for every path and record the input could hold.
fn check_decrypt_streams(data: &[u8], expected: &Result<Entries, u32>) {
    let mut paths = vec![0; data.len()];
    let mut records: Vec<RpgmardRecord> = (0..data.len() / 16)
        .map(|_| RpgmardRecord { reserved: [0; 4] })
        .collect();

    let mut stream = Stream::new(data.to_vec(), Knobs::new(data, 1), true);
    let mut visits = Visits {
        knobs: Knobs::new(data, 2),
        found: Entries::new(),
    };
    // SAFETY: the workspaces, `stream` and `visits` outlive the call, and nothing else uses them meanwhile.
    let status = unsafe {
        rpgmard_decrypt_stream(
            stream.reader(),
            paths.as_mut_ptr(),
            paths.len(),
            records.as_mut_ptr(),
            records.len(),
            ptr::from_mut(&mut visits).cast(),
            Some(visit),
        )
    };
    check_stream("rpgmard_decrypt_stream", status, &stream, &visits, expected);

    let mut stream = Stream::new(data.to_vec(), Knobs::new(data, 3), true);
    let mut visits = Visits {
        knobs: Knobs::new(data, 4),
        found: Entries::new(),
    };
    // SAFETY: as above.
    let status = unsafe {
        rpgmard_decrypt_seek(
            stream.seek_reader(),
            paths.as_mut_ptr(),
            paths.len(),
            ptr::from_mut(&mut visits).cast(),
            Some(visit),
        )
    };
    check_stream("rpgmard_decrypt_seek", status, &stream, &visits, expected);
}

/// Encrypts `chunks` through both stream encoders, whose payload readers and writers transfer short counts.
fn check_encrypt_streams(chunks: &[(&[u8], &[u8])], engine: Engine, c_engine: u32, expected: &[u8]) {
    for seeking in [false, true] {
        let name = if seeking {
            "rpgmard_encrypt_seek"
        } else {
            "rpgmard_encrypt_stream"
        };
        let mut payloads: Vec<Stream> = chunks
            .iter()
            .enumerate()
            .map(|(index, (_, body))| Stream::new(body.to_vec(), Knobs::new(body, index as u64), false))
            .collect();
        let entries: Vec<RpgmardStreamEntry> = chunks
            .iter()
            .zip(&mut payloads)
            .map(|((path, body), payload)| RpgmardStreamEntry {
                path: path.as_ptr(),
                path_len: path.len(),
                size: u32::try_from(body.len()).unwrap(),
                reader: payload.reader(),
            })
            .collect();
        let mut out = Stream::new(Vec::new(), Knobs::new(expected, 5 + u64::from(seeking)), true);
        let context = ptr::from_mut(&mut out).cast();

        // SAFETY: `entries`, the paths and payloads they point to, and `out` outlive the call.
        let status = unsafe {
            if seeking {
                let writer = RpgmardSeekWriter {
                    context,
                    write: Some(write),
                    seek: Some(seek),
                };
                rpgmard_encrypt_seek(entries.as_ptr(), entries.len(), c_engine, writer)
            } else {
                let writer = RpgmardWriter {
                    context,
                    write: Some(write),
                };
                rpgmard_encrypt_stream(entries.as_ptr(), entries.len(), c_engine, writer)
            }
        };

        if out.failed {
            assert!(
                status == RpgmardStatus::IoError,
                "{engine} {name}: a failing writer gave {}",
                status as u32
            );
        } else {
            assert!(
                status == RpgmardStatus::Ok,
                "{engine} {name}: refused what encrypt_to_vec wrote"
            );
            assert!(out.bytes == expected, "{engine} {name}: differs from encrypt_to_vec");
        }
    }
}

fn main() {
    afl::fuzz!(|data: &[u8]| run(data));
}

fn run(data: &[u8]) {
    // Statuses are compared as numbers, which can be printed.
    let expected = decrypt_in_place(&mut data.to_vec())
        .map(|entries| {
            entries
                .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
                .collect::<Vec<_>>()
        })
        .map_err(|error| RpgmardStatus::from(error) as u32);
    let found = c_decrypt(&mut data.to_vec()).map_err(|status| status as u32);
    assert_eq!(found, expected, "input: {data:?}");
    check_decrypt_streams(data, &expected);

    // Capped, which keeps the archive far below what the writer refuses.
    check_encrypt(&data[..data.len().min(4096)]);
}
