use super::*;
use core::ptr;

const OLDER: u32 = RpgmardEngine::Older as u32;
const VXACE: u32 = RpgmardEngine::Vxace as u32;

fn entry(path: &'static [u8], data: &'static [u8]) -> RpgmardArchiveEntry {
    RpgmardArchiveEntry {
        path: path.as_ptr(),
        path_len: path.len(),
        data: data.as_ptr(),
        data_len: data.len(),
    }
}

fn encrypt(entries: &[RpgmardArchiveEntry], engine: u32) -> Result<Vec<u8>, RpgmardStatus> {
    let size = unsafe { rpgmard_encrypted_buffer_size(entries.as_ptr(), entries.len(), engine) };
    let mut buffer = vec![0xAA; size];
    let status = unsafe {
        rpgmard_encrypt(
            entries.as_ptr(),
            entries.len(),
            engine,
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };

    if status == RpgmardStatus::Ok {
        Ok(buffer)
    } else {
        Err(status)
    }
}

/// Returns every `(path, data)` of `archive`, or the status `rpgmard_decrypter_start` failed with.
fn decrypt(archive: &mut [u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, RpgmardStatus> {
    let mut decrypter = mem::MaybeUninit::<RpgmardDecrypter>::uninit();
    let decrypter = decrypter.as_mut_ptr();

    unsafe {
        assert!(rpgmard_decrypter_init(decrypter) == RpgmardStatus::Ok);

        let status = rpgmard_decrypter_start(decrypter, archive.as_mut_ptr(), archive.len());
        if status != RpgmardStatus::Ok {
            assert!(!rpgmard_decrypter_next_entry(decrypter, &mut entry(b"", b"")));
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), 0);
            return Err(status);
        }

        let mut found = Vec::<(Vec<u8>, Vec<u8>)>::new();
        let mut out = entry(b"", b"");
        while rpgmard_decrypter_next_entry(decrypter, &mut out) {
            found.push((
                bytes(out.path, out.path_len).to_vec(),
                bytes(out.data, out.data_len).to_vec(),
            ));
        }
        Ok(found)
    }
}

#[test]
fn round_trip_with_null_empty_data() {
    for engine in [OLDER, VXACE] {
        let mut entries = [entry(b"Graphics\\a.png", b"0123456789"), entry(b"empty", b"")];
        entries[1].data = ptr::null();

        let mut archive = encrypt(&entries, engine).unwrap();

        assert_eq!(
            decrypt(&mut archive).unwrap(),
            [
                (b"Graphics\\a.png".to_vec(), b"0123456789".to_vec()),
                (b"empty".to_vec(), vec![])
            ]
        );
    }
}

#[cfg(not(miri))]
#[test]
fn decrypts_real_archives() {
    for archive in [
        &include_bytes!("../../tests/Game.rgss3a")[..],
        &include_bytes!("../../tests/Game.rgss2a")[..],
    ] {
        // The C API must hand out exactly what the library decrypts. Both decrypt in place, so each gets a copy.
        let mut copy = archive.to_vec();
        let mut archive = archive.to_vec();
        let found = decrypt(&mut archive).unwrap();
        assert!(!found.is_empty());
        assert!(found.iter().all(|(path, _)| path.contains(&b'\\')));

        let expected: Vec<_> = rpgmad_lib::decrypt_in_place(&mut copy)
            .unwrap()
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect();
        assert!(found == expected);
    }
}

#[test]
fn entries_left_counts_down() {
    let entries = [entry(b"a", b"1"), entry(b"b", b"2"), entry(b"c", b"3")];
    let mut archive = encrypt(&entries, VXACE).unwrap();

    let mut decrypter = mem::MaybeUninit::<RpgmardDecrypter>::uninit();
    let decrypter = decrypter.as_mut_ptr();
    unsafe {
        rpgmard_decrypter_init(decrypter);
        assert_eq!(rpgmard_decrypter_entries_left(decrypter), 0);
        rpgmard_decrypter_start(decrypter, archive.as_mut_ptr(), archive.len());

        let mut out = entry(b"", b"");
        for left in [3, 2, 1, 0] {
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), left);
            assert_eq!(rpgmard_decrypter_next_entry(decrypter, &mut out), left != 0);
        }
    }
}

#[test]
fn invalid_archives_report_statuses() {
    assert_eq!(decrypt(&mut []).err(), Some(RpgmardStatus::Truncated));
    assert_eq!(decrypt(&mut [0; 8]).err(), Some(RpgmardStatus::InvalidHeader));
    assert_eq!(
        decrypt(&mut b"RGSSAD\0\x02".to_vec()).err(),
        Some(RpgmardStatus::InvalidEngine)
    );
    assert_eq!(
        decrypt(&mut b"RGSSAD\0\x01\x01".to_vec()).err(),
        Some(RpgmardStatus::Truncated)
    );

    let mut archive = encrypt(&[entry(b"a", b"hello")], VXACE).unwrap();
    archive.truncate(archive.len() - 1);
    assert_eq!(decrypt(&mut archive).err(), Some(RpgmardStatus::Truncated));
}

#[test]
fn null_arguments() {
    let mut byte = 0u8;
    let mut out = entry(b"", b"");
    let entries = [entry(b"a", b"b")];

    unsafe {
        assert!(rpgmard_decrypter_init(ptr::null_mut()) == RpgmardStatus::NullArgument);
        assert!(rpgmard_decrypter_start(ptr::null_mut(), &mut byte, 1) == RpgmardStatus::NullArgument);
        assert!(!rpgmard_decrypter_next_entry(ptr::null_mut(), &mut out));
        assert_eq!(rpgmard_decrypter_entries_left(ptr::null_mut()), 0);
        assert_eq!(rpgmard_encrypted_buffer_size(ptr::null(), 1, VXACE), 0);
        assert!(rpgmard_encrypt(ptr::null(), 1, VXACE, &mut byte, 1) == RpgmardStatus::NullArgument);
        assert!(rpgmard_encrypt(entries.as_ptr(), 1, VXACE, ptr::null_mut(), 0) == RpgmardStatus::NullArgument);
        assert_eq!(rpgmard_engine_from_extension(ptr::null(), 1), 0);
        assert!(!rpgmard_entry_path_is_safe(ptr::null(), 1));
    }
}

#[test]
fn restart_replaces_the_archive() {
    let mut first = encrypt(&[entry(b"a", b"1"), entry(b"b", b"2")], VXACE).unwrap();
    let mut second = encrypt(&[entry(b"c", b"3")], OLDER).unwrap();

    let mut decrypter = mem::MaybeUninit::<RpgmardDecrypter>::uninit();
    let decrypter = decrypter.as_mut_ptr();
    unsafe {
        assert!(rpgmard_decrypter_init(decrypter) == RpgmardStatus::Ok);
        assert!(rpgmard_decrypter_start(decrypter, first.as_mut_ptr(), first.len()) == RpgmardStatus::Ok);
        assert_eq!(rpgmard_decrypter_entries_left(decrypter), 2);

        assert!(rpgmard_decrypter_start(decrypter, second.as_mut_ptr(), second.len()) == RpgmardStatus::Ok);
        assert_eq!(rpgmard_decrypter_entries_left(decrypter), 1);

        // A null `out_entry` is refused without taking an entry.
        assert!(!rpgmard_decrypter_next_entry(decrypter, ptr::null_mut()));
        assert_eq!(rpgmard_decrypter_entries_left(decrypter), 1);

        let mut out = entry(b"", b"");
        assert!(rpgmard_decrypter_next_entry(decrypter, &mut out));
        assert_eq!(bytes(out.path, out.path_len), b"c");
        assert_eq!(bytes(out.data, out.data_len), b"3");
        assert!(!rpgmard_decrypter_next_entry(decrypter, &mut out));
    }
}

#[test]
fn rejects_invalid_arguments() {
    let entries = [entry(b"a", b"b")];
    assert!(encrypt(&entries, 2).err() == Some(RpgmardStatus::InvalidEngine));
    assert_eq!(unsafe { rpgmard_encrypted_buffer_size(entries.as_ptr(), 1, 2) }, 0);

    let mut buffer = [0u8; 1];
    let status = unsafe { rpgmard_encrypt(entries.as_ptr(), 1, VXACE, buffer.as_mut_ptr(), 1) };
    assert!(status == RpgmardStatus::BufferTooSmall);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn too_large_archives_are_reported_not_written() {
    // Zeroed memory is only committed when touched, so five of these cost nothing.
    let big = vec![0u8; 1 << 30];
    let big_entry = RpgmardArchiveEntry {
        path: b"a".as_ptr(),
        path_len: 1,
        data: big.as_ptr(),
        data_len: big.len(),
    };
    let entries = [(); 5].map(|()| RpgmardArchiveEntry { ..big_entry });

    let mut buffer = [0xAAu8; 16];
    let status = unsafe { rpgmard_encrypt(entries.as_ptr(), 5, VXACE, buffer.as_mut_ptr(), buffer.len()) };

    assert!(status == RpgmardStatus::TooLarge);
    assert_eq!(buffer, [0xAA; 16]);
}

#[test]
fn failed_start_with_null_data_drops_the_previous_archive() {
    let mut archive = encrypt(&[entry(b"a", b"b")], VXACE).unwrap();

    let mut decrypter = mem::MaybeUninit::<RpgmardDecrypter>::uninit();
    let decrypter = decrypter.as_mut_ptr();
    unsafe {
        assert!(rpgmard_decrypter_init(decrypter) == RpgmardStatus::Ok);
        assert!(rpgmard_decrypter_start(decrypter, archive.as_mut_ptr(), archive.len()) == RpgmardStatus::Ok);
        assert!(rpgmard_decrypter_start(decrypter, ptr::null_mut(), 0) == RpgmardStatus::NullArgument);
        assert_eq!(rpgmard_decrypter_entries_left(decrypter), 0);
        assert!(!rpgmard_decrypter_next_entry(decrypter, &mut entry(b"", b"")));
    }
}

#[test]
fn empty_archive_with_null_entry_list() {
    for engine in [OLDER, VXACE] {
        let size = unsafe { rpgmard_encrypted_buffer_size(ptr::null(), 0, engine) };
        let mut archive = vec![0xAA; size];

        let status = unsafe { rpgmard_encrypt(ptr::null(), 0, engine, archive.as_mut_ptr(), archive.len()) };
        assert!(status == RpgmardStatus::Ok);
        assert!(decrypt(&mut archive).unwrap().is_empty());
    }
}

#[test]
fn encrypt_initializes_malloc_style_storage() {
    let entries = [entry(b"Data\\a", b"hello")];
    for engine in [OLDER, VXACE] {
        let expected = encrypt(&entries, engine).unwrap();
        let mut storage = [mem::MaybeUninit::<u8>::uninit(); 64];
        assert!(expected.len() <= storage.len());
        let output = storage.as_mut_ptr().cast::<u8>();
        // SAFETY: the separate stack buffer is writable, and success initializes exactly the archive prefix.
        unsafe {
            assert_eq!(
                rpgmard_encrypt(entries.as_ptr(), entries.len(), engine, output, storage.len()),
                RpgmardStatus::Ok
            );
            assert_eq!(slice::from_raw_parts(output, expected.len()), expected);
        }
    }
}

#[test]
fn engine_extensions_and_path_safety() {
    let engine = |ext: &str| unsafe { rpgmard_engine_from_extension(ext.as_ptr(), ext.len()) };
    assert_eq!(engine("RGSSAD"), OLDER);
    assert_eq!(engine("rgss2a"), OLDER);
    assert_eq!(engine("rgss3a"), VXACE);
    assert_eq!(engine("zip"), 0);
    assert_eq!(unsafe { rpgmard_engine_from_extension([0xFF].as_ptr(), 1) }, 0);

    let safe = |path: &[u8]| unsafe { rpgmard_entry_path_is_safe(path.as_ptr(), path.len()) };
    assert!(safe(b"Graphics\\a.png"));
    assert!(!safe(b"../escape.png"));
}

/// The listed statuses as an array. The `match` fails to compile if a status is missing from the list.
macro_rules! all_statuses {
        ($($name:ident),+ $(,)?) => {
            [$(RpgmardStatus::$name),+].map(|status| match status {
                $(RpgmardStatus::$name)|+ => status,
            })
        };
    }

#[test]
fn status_messages() {
    let message = |status| unsafe { CStr::from_ptr(rpgmard_status_message(status)) };
    let unknown = message(u32::MAX);

    // Every status up to the first unknown one has a message of its own.
    let messages: Vec<_> = (0..).map(message).take_while(|&text| text != unknown).collect();
    for status in all_statuses!(
        Ok,
        InvalidHeader,
        InvalidEngine,
        NullArgument,
        BufferTooSmall,
        Truncated,
        Corrupt,
        TooLarge,
        Unknown,
        TooManyEntries,
        IoError,
        WorkspaceTooSmall,
        ChangedEntries,
    ) {
        assert!(message(status as u32) != unknown, "{status:?}");
    }
    for (index, text) in messages.iter().enumerate() {
        assert!(!text.to_bytes().is_empty());
        assert!(!messages[..index].contains(text), "{text:?}");
    }
}

#[test]
fn archive_errors_map_to_their_statuses() {
    assert_eq!(
        RpgmardStatus::from(ExtractError::Corrupt { offset: 0 }),
        RpgmardStatus::Corrupt
    );
    assert_eq!(
        RpgmardStatus::from(ExtractError::TooManyEntries),
        RpgmardStatus::TooManyEntries
    );
    assert_eq!(
        RpgmardStatus::from(EncryptError::TooManyEntries),
        RpgmardStatus::TooManyEntries
    );
    assert_eq!(RpgmardStatus::from(EncryptError::TooLarge), RpgmardStatus::TooLarge);
}

#[test]
fn streaming_callbacks_round_trip_and_report_errors() {
    use core::ffi::c_void;

    unsafe extern "C" fn read(ctx: *mut c_void, dst: *mut u8, size: usize) -> usize {
        let bytes = unsafe { &mut *ctx.cast::<&[u8]>() };
        let n = bytes.len().min(size).min(3);
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, n);
        }
        *bytes = &bytes[n..];
        n
    }
    fn reader(bytes: &mut &[u8]) -> RpgmardReader {
        RpgmardReader {
            context: core::ptr::from_mut(bytes).cast(),
            read: Some(read),
        }
    }
    unsafe extern "C" fn write(ctx: *mut c_void, src: *const u8, size: usize) -> usize {
        let n = size.min(2);
        unsafe {
            (&mut *ctx.cast::<Vec<u8>>()).extend_from_slice(slice::from_raw_parts(src, n));
        }
        n
    }
    unsafe extern "C" fn visit(ctx: *mut c_void, name: *const u8, len: usize, size: u32, data: RpgmardReader) -> bool {
        let mut buf = [0; 32];
        if unsafe { slice::from_raw_parts(name, len) } != b"p" || size != 5 {
            return false;
        }
        let read = data.read.unwrap();
        loop {
            let n = unsafe { read(data.context, buf.as_mut_ptr(), buf.len()) };
            if n == 0 {
                return true;
            }
            if n > buf.len() {
                return false;
            }
            unsafe {
                (&mut *ctx.cast::<Vec<u8>>()).extend_from_slice(&buf[..n]);
            }
        }
    }
    for engine in [OLDER, VXACE] {
        let mut payload = b"hello".as_slice();
        let entry = RpgmardStreamEntry {
            path: b"p".as_ptr(),
            path_len: 1,
            size: 5,
            reader: reader(&mut payload),
        };
        let mut archive = Vec::<u8>::new();
        let writer = RpgmardWriter {
            context: core::ptr::from_mut(&mut archive).cast(),
            write: Some(write),
        };
        assert_eq!(
            unsafe { rpgmard_encrypt_stream(&entry, 1, engine, writer) },
            RpgmardStatus::Ok
        );
        let mut decoded = Vec::<u8>::new();
        let ctx = core::ptr::from_mut(&mut decoded).cast();
        let mut records = RpgmardRecord { reserved: [0; 4] };
        let mut extract = |input: &mut &[u8], path_cap| unsafe {
            rpgmard_decrypt_stream(
                reader(input),
                [0u8].as_mut_ptr(),
                path_cap,
                &mut records,
                1,
                ctx,
                Some(visit),
            )
        };
        assert_eq!(extract(&mut archive.as_slice(), 0), RpgmardStatus::WorkspaceTooSmall);
        assert_eq!(extract(&mut archive.as_slice(), 1), RpgmardStatus::Ok);
        assert_eq!(decoded, b"hello");
        assert_eq!(extract(&mut &archive[..archive.len() - 1], 1), RpgmardStatus::Truncated);

        for bad_size in [4, 6] {
            let mut bad_payload = b"hello".as_slice();
            let bad_entry = RpgmardStreamEntry {
                path: b"p".as_ptr(),
                path_len: 1,
                size: bad_size,
                reader: reader(&mut bad_payload),
            };
            let mut out = Vec::<u8>::new();
            let writer = RpgmardWriter {
                context: core::ptr::from_mut(&mut out).cast(),
                write: Some(write),
            };
            assert_eq!(
                unsafe { rpgmard_encrypt_stream(&bad_entry, 1, engine, writer) },
                RpgmardStatus::ChangedEntries
            );
        }
    }

    unsafe extern "C" fn fail_write(_ctx: *mut c_void, _src: *const u8, _size: usize) -> usize {
        usize::MAX
    }
    unsafe extern "C" fn fail_read(_ctx: *mut c_void, _dst: *mut u8, _size: usize) -> usize {
        usize::MAX
    }
    unsafe extern "C" fn abort_visit(
        _ctx: *mut c_void,
        _name: *const u8,
        _len: usize,
        _size: u32,
        _data: RpgmardReader,
    ) -> bool {
        false
    }

    let mut payload = b"hello".as_slice();
    let entry = RpgmardStreamEntry {
        path: b"p".as_ptr(),
        path_len: 1,
        size: 5,
        reader: reader(&mut payload),
    };
    let mut archive = Vec::<u8>::new();
    let mut ok_writer = || RpgmardWriter {
        context: core::ptr::from_mut(&mut archive).cast(),
        write: Some(write),
    };
    assert_eq!(
        unsafe { rpgmard_encrypt_stream(&entry, 1, VXACE, ok_writer()) },
        RpgmardStatus::Ok
    );

    let mut fail_payload = b"hello".as_slice();
    let fail_entry = RpgmardStreamEntry {
        path: b"p".as_ptr(),
        path_len: 1,
        size: 5,
        reader: reader(&mut fail_payload),
    };
    let fail_writer = RpgmardWriter {
        context: ptr::null_mut(),
        write: Some(fail_write),
    };
    assert_eq!(
        unsafe { rpgmard_encrypt_stream(&fail_entry, 1, VXACE, fail_writer) },
        RpgmardStatus::IoError
    );

    let null_writer = RpgmardWriter {
        context: ptr::null_mut(),
        write: None,
    };
    assert_eq!(
        unsafe { rpgmard_encrypt_stream(&entry, 1, VXACE, null_writer) },
        RpgmardStatus::NullArgument
    );
    assert_eq!(
        unsafe { rpgmard_encrypt_stream(ptr::null(), 1, VXACE, ok_writer()) },
        RpgmardStatus::NullArgument
    );
    let null_path_entry = RpgmardStreamEntry {
        path: ptr::null(),
        path_len: 1,
        size: 0,
        reader: reader(&mut [].as_slice()),
    };
    assert_eq!(
        unsafe { rpgmard_encrypt_stream(&null_path_entry, 1, VXACE, ok_writer()) },
        RpgmardStatus::NullArgument
    );
    let null_read_entry = RpgmardStreamEntry {
        path: b"p".as_ptr(),
        path_len: 1,
        size: 0,
        reader: RpgmardReader {
            context: ptr::null_mut(),
            read: None,
        },
    };
    assert_eq!(
        unsafe { rpgmard_encrypt_stream(&null_read_entry, 1, VXACE, ok_writer()) },
        RpgmardStatus::NullArgument
    );

    let mut paths = [0u8; 1];
    let mut records = RpgmardRecord { reserved: [0; 4] };
    assert_eq!(
        unsafe {
            rpgmard_decrypt_stream(
                reader(&mut archive.as_slice()),
                paths.as_mut_ptr(),
                1,
                &mut records,
                1,
                ptr::null_mut(),
                Some(abort_visit),
            )
        },
        RpgmardStatus::IoError
    );
    assert_eq!(
        unsafe {
            rpgmard_decrypt_stream(
                RpgmardReader {
                    context: ptr::null_mut(),
                    read: Some(fail_read),
                },
                paths.as_mut_ptr(),
                1,
                &mut records,
                1,
                ptr::null_mut(),
                Some(visit),
            )
        },
        RpgmardStatus::IoError
    );
    assert_eq!(
        unsafe {
            rpgmard_decrypt_stream(
                reader(&mut archive.as_slice()),
                paths.as_mut_ptr(),
                1,
                &mut records,
                1,
                ptr::null_mut(),
                None,
            )
        },
        RpgmardStatus::NullArgument
    );
    assert_eq!(
        unsafe {
            rpgmard_decrypt_stream(
                RpgmardReader {
                    context: ptr::null_mut(),
                    read: None,
                },
                paths.as_mut_ptr(),
                1,
                &mut records,
                1,
                ptr::null_mut(),
                Some(visit),
            )
        },
        RpgmardStatus::NullArgument
    );
    assert_eq!(
        unsafe {
            rpgmard_decrypt_stream(
                reader(&mut archive.as_slice()),
                ptr::null_mut(),
                1,
                &mut records,
                1,
                ptr::null_mut(),
                Some(visit),
            )
        },
        RpgmardStatus::NullArgument
    );
    assert_eq!(
        unsafe {
            rpgmard_decrypt_stream(
                reader(&mut archive.as_slice()),
                paths.as_mut_ptr(),
                1,
                ptr::null_mut(),
                1,
                ptr::null_mut(),
                Some(visit),
            )
        },
        RpgmardStatus::NullArgument
    );
}

#[test]
fn seek_callbacks_round_trip_and_check_nulls() {
    use std::io::{Cursor, Read as _, SeekFrom, Write as _};

    unsafe extern "C" fn read_cursor(ctx: *mut core::ffi::c_void, buf: *mut u8, len: usize) -> usize {
        let cursor = unsafe { &mut *ctx.cast::<Cursor<&[u8]>>() };
        let dst = unsafe { slice::from_raw_parts_mut(buf, len) };
        cursor.read(dst).unwrap_or(usize::MAX)
    }
    unsafe extern "C" fn write_cursor(ctx: *mut core::ffi::c_void, buf: *const u8, len: usize) -> usize {
        let cursor = unsafe { &mut *ctx.cast::<Cursor<Vec<u8>>>() };
        let src = unsafe { slice::from_raw_parts(buf, len) };
        cursor.write(src).unwrap_or(usize::MAX)
    }
    unsafe extern "C" fn seek_cursor<T: std::io::Seek>(
        ctx: *mut core::ffi::c_void,
        offset: i64,
        whence: RpgmardSeekFrom,
        out_pos: *mut u64,
    ) -> bool {
        let target = unsafe { &mut *ctx.cast::<T>() };
        let pos = match whence {
            RpgmardSeekFrom::Start => SeekFrom::Start(offset as u64),
            RpgmardSeekFrom::Current => SeekFrom::Current(offset),
            RpgmardSeekFrom::End => SeekFrom::End(offset),
        };
        let Ok(new_pos) = target.seek(pos) else {
            return false;
        };
        unsafe { *out_pos = new_pos };
        true
    }
    unsafe extern "C" fn read_slice(ctx: *mut core::ffi::c_void, buf: *mut u8, len: usize) -> usize {
        let slice_ref = unsafe { &mut *ctx.cast::<&[u8]>() };
        let n = len.min(slice_ref.len());
        unsafe { ptr::copy_nonoverlapping(slice_ref.as_ptr(), buf, n) };
        *slice_ref = &slice_ref[n..];
        n
    }
    unsafe extern "C" fn collect(
        ctx: *mut core::ffi::c_void,
        name: *const u8,
        name_len: usize,
        size: u32,
        reader: RpgmardReader,
    ) -> bool {
        let found = unsafe { &mut *ctx.cast::<Vec<(Vec<u8>, Vec<u8>)>>() };
        let name = unsafe { slice::from_raw_parts(name, name_len) }.to_vec();
        let mut data = vec![0u8; size as usize];
        let mut read = 0usize;
        while read < data.len() {
            let n = unsafe { reader.read.unwrap()(reader.context, data[read..].as_mut_ptr(), data.len() - read) };
            if n == 0 || n == usize::MAX {
                return false;
            }
            read += n;
        }
        found.push((name, data));
        true
    }

    for engine in [OLDER, VXACE] {
        let mut payload1: &[u8] = b"hello";
        let mut payload2: &[u8] = b"world!";
        let stream_entries = [
            RpgmardStreamEntry {
                path: b"first".as_ptr(),
                path_len: 5,
                size: payload1.len() as u32,
                reader: RpgmardReader {
                    context: (&raw mut payload1).cast(),
                    read: Some(read_slice),
                },
            },
            RpgmardStreamEntry {
                path: b"second".as_ptr(),
                path_len: 6,
                size: payload2.len() as u32,
                reader: RpgmardReader {
                    context: (&raw mut payload2).cast(),
                    read: Some(read_slice),
                },
            },
        ];

        let mut out = Cursor::new(Vec::<u8>::new());
        let status = unsafe {
            rpgmard_encrypt_seek(
                stream_entries.as_ptr(),
                stream_entries.len(),
                engine,
                RpgmardSeekWriter {
                    context: (&raw mut out).cast(),
                    write: Some(write_cursor),
                    seek: Some(seek_cursor::<Cursor<Vec<u8>>>),
                },
            )
        };
        assert_eq!(status, RpgmardStatus::Ok);

        let archive = out.into_inner();
        let mut in_cursor = Cursor::new(archive.as_slice());
        // Single-path buffer of 6 bytes (less than 5 + 6 = 11 total path bytes), zero records.
        let mut path_buf = [0u8; 6];
        let mut found = Vec::<(Vec<u8>, Vec<u8>)>::new();
        let status = unsafe {
            rpgmard_decrypt_seek(
                RpgmardSeekReader {
                    context: (&raw mut in_cursor).cast(),
                    read: Some(read_cursor),
                    seek: Some(seek_cursor::<Cursor<&[u8]>>),
                },
                path_buf.as_mut_ptr(),
                path_buf.len(),
                (&raw mut found).cast(),
                Some(collect),
            )
        };
        assert_eq!(status, RpgmardStatus::Ok);
        assert_eq!(
            found,
            vec![
                (b"first".to_vec(), b"hello".to_vec()),
                (b"second".to_vec(), b"world!".to_vec()),
            ]
        );
    }

    assert_eq!(
        unsafe {
            rpgmard_encrypt_seek(
                ptr::null(),
                0,
                VXACE,
                RpgmardSeekWriter {
                    context: ptr::null_mut(),
                    write: None,
                    seek: None,
                },
            )
        },
        RpgmardStatus::NullArgument
    );
    assert_eq!(
        unsafe {
            rpgmard_decrypt_seek(
                RpgmardSeekReader {
                    context: ptr::null_mut(),
                    read: None,
                    seek: None,
                },
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                None,
            )
        },
        RpgmardStatus::NullArgument
    );
}
