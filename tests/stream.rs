use rpgmad_lib::{
    ArchiveEntry, DecodeError, EncodeError, EncryptError, Engine, EntrySource, ExtractError, Record, decrypt, encrypt,
    io,
};
#[cfg(feature = "std")]
use rpgmad_lib::{decrypt_seek, encrypt_seek};

struct ShortReader<'a>(&'a [u8], usize);
impl io::Read for ShortReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.1 += 1;
        if self.1 % 5 == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(1 + self.1 % 7);
        io::Read::read(&mut self.0, &mut buf[..n])
    }
}
struct ShortWriter(Vec<u8>, usize);
impl io::Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.1 += 1;
        if self.1 % 5 == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(3);
        self.0.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}
struct Source<'a> {
    bytes: &'a [u8],
    name: &'a [u8],
    size: usize,
    opens: core::cell::Cell<usize>,
}
impl EntrySource for Source<'_> {
    fn path(&self) -> &[u8] {
        self.name
    }
    fn size(&self) -> usize {
        self.size
    }
    fn open(&self) -> io::Result<impl io::Read> {
        self.opens.set(self.opens.get() + 1);
        Ok(ShortReader(self.bytes, 0))
    }
}

#[test]
fn short_transfers_match_buffers_and_skip_unread_plaintext() {
    let (data_len, path_len) = if cfg!(miri) { (200u32, 64) } else { (17011u32, 8195) };
    let bytes: Vec<u8> = (0..data_len).map(|i| i.wrapping_mul(717) as u8).collect();
    let entries = [
        ArchiveEntry {
            path: &bytes[..path_len],
            data: &bytes,
        },
        ArchiveEntry {
            path: b"second",
            data: &bytes,
        },
    ];
    for engine in [Engine::Older, Engine::Vxace] {
        let sources = entries.map(|entry| Source {
            bytes: entry.data,
            name: entry.path,
            size: entry.data.len(),
            opens: 0.into(),
        });
        let mut output = ShortWriter(Vec::new(), 0);
        encrypt(&sources, engine, &mut output).unwrap();
        assert!(sources.iter().all(|s| s.opens.get() == 1));
        let mut expected = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
        rpgmad_lib::encrypt_to_slice(entries, engine, &mut expected).unwrap();
        assert_eq!(output.0, expected);

        let mut seen = 0;
        decrypt(
            &mut ShortReader(&expected, 0),
            &mut [0; 8201],
            &mut [Record::default(); 2],
            |path, size, data| {
                assert_eq!(path, entries[seen].path);
                assert_eq!(size as usize, bytes.len());
                let n = if seen == 0 { 3 } else { bytes.len() };
                let mut actual = vec![0; n];
                io::read_exact(data, &mut actual)?;
                assert_eq!(actual, bytes[..n]);
                if seen == 1 {
                    assert_eq!(io::Read::read(data, &mut [0])?, 0);
                }
                seen += 1;
                Ok::<_, io::Error>(())
            },
        )
        .unwrap();
        assert_eq!(seen, 2);
    }
}

#[test]
fn failures_distinguish_storage_payload_transport_and_visitor() {
    for engine in [Engine::Older, Engine::Vxace] {
        let entries = [ArchiveEntry {
            path: b"abc",
            data: b"test",
        }];
        let mut buf = [0; 64];
        let archive = rpgmad_lib::encrypt_to_slice(entries, engine, &mut buf).unwrap();
        let decode = |bytes: &[u8], paths: &mut [u8], records: &mut [Record]| {
            decrypt(&mut &*bytes, paths, records, |_, _, _| Ok::<_, ()>(()))
        };
        let mut records = [Record::default()];
        assert!(matches!(
            decode(archive, &mut [], &mut records),
            Err(DecodeError::WorkspaceTooSmall)
        ));
        if engine.is_vx_ace() {
            assert!(matches!(
                decode(archive, &mut [0; 3], &mut []),
                Err(DecodeError::WorkspaceTooSmall)
            ));
        }
        assert!(matches!(decode(&archive[..archive.len()-1], &mut [0; 3], &mut records),
            Err(DecodeError::Archive(ExtractError::Truncated { offset })) if offset == (archive.len()-4) as u64));
        assert!(matches!(
            decrypt(&mut &*archive, &mut [0; 3], &mut records, |_, _, _| Err(123)),
            Err(DecodeError::Visitor(123))
        ));

        for size in [3, 5] {
            let sources = [Source {
                bytes: b"test",
                name: b"abc",
                size,
                opens: 0.into(),
            }];
            assert!(matches!(
                encrypt(&sources, engine, &mut &mut [0; 64][..]),
                Err(EncodeError::Archive(EncryptError::ChangedEntries))
            ));
        }
        assert!(
            matches!(encrypt(entries, engine, &mut &mut [][..]), Err(EncodeError::Io(err)) if err.kind() == io::ErrorKind::WriteZero)
        );
    }
}

#[cfg(all(feature = "std", not(all(miri, windows))))]
#[test]
fn file_streams_round_trip() {
    use std::fs::{self, File};
    use std::path::Path;

    struct FileSource<'a>(&'a Path);
    const PLAINTEXT: &[u8] = b"file-backed payload\0\xff";
    impl EntrySource for FileSource<'_> {
        fn path(&self) -> &[u8] {
            b"Data/map"
        }
        fn size(&self) -> usize {
            PLAINTEXT.len()
        }
        fn open(&self) -> io::Result<impl io::Read> {
            File::open(self.0)
        }
    }

    let dir = std::env::temp_dir().join(format!("rpgmad-stream-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let input = dir.join("input");
    let archive = dir.join("archive");
    let output = dir.join("output");
    fs::write(&input, PLAINTEXT).unwrap();
    let source = FileSource(&input);
    for engine in [Engine::Older, Engine::Vxace] {
        encrypt([&source], engine, &mut File::create(&archive).unwrap()).unwrap();
        decrypt(
            &mut File::open(&archive).unwrap(),
            &mut [0; 8],
            &mut [Record::default()],
            |path, size, data| {
                assert_eq!(path, source.path());
                assert_eq!(size as usize, PLAINTEXT.len());
                std::io::copy(data, &mut File::create_new(&output)?)?;
                Ok::<_, io::Error>(())
            },
        )
        .unwrap();
        assert_eq!(fs::read(&output).unwrap(), PLAINTEXT);
        fs::remove_file(&output).unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "std")]
#[test]
fn original_transport_error_survives_payload_callback() {
    struct FailsAtEnd<'a>(&'a [u8]);
    impl std::io::Read for FailsAtEnd<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::new(io::ErrorKind::UnexpectedEof, "device disconnected"));
            }
            self.0.read(buf)
        }
    }
    let mut buf = [0; 64];
    let archive = rpgmad_lib::encrypt_to_slice(
        [ArchiveEntry {
            path: b"",
            data: b"abc",
        }],
        Engine::Older,
        &mut buf,
    )
    .unwrap();
    let mut input = FailsAtEnd(&archive[..archive.len() - 1]);
    let result = decrypt(&mut input, &mut [], &mut [], |_, _, reader| {
        io::read_exact(reader, &mut [0; 3])
    });
    assert!(matches!(result, Err(DecodeError::Io(err)) if err.to_string() == "device disconnected"));
}

#[test]
fn vxace_nondefault_keys_and_payload_gap() {
    let table_key = 0x1234_5678u32.wrapping_mul(9).wrapping_add(3);
    let data_key = 0xabcd_efdcu32;
    let mut archive = b"RGSSAD\0\x03".to_vec();
    archive.extend(0x1234_5678u32.to_le_bytes());
    for field in [45, 3, data_key, 1] {
        archive.extend((field ^ table_key).to_le_bytes());
    }
    archive.push(b'p' ^ table_key as u8);
    archive.extend(table_key.to_le_bytes());
    archive.resize(45, 0x77);
    archive.extend(
        b"abc"
            .iter()
            .zip(data_key.to_le_bytes())
            .map(|(byte, mask)| byte ^ mask),
    );
    let mut count = 0;
    decrypt(
        &mut archive.as_slice(),
        &mut [0],
        &mut [Record::default()],
        |name, size, reader| {
            assert_eq!((name, size), (&b"p"[..], 3));
            let mut data = [0; 3];
            io::read_exact(reader, &mut data)?;
            assert_eq!(&data, b"abc");
            count += 1;
            Ok::<_, io::Error>(())
        },
    )
    .unwrap();
    assert_eq!(count, 1);
}

#[cfg(feature = "alloc")]
#[test]
fn stream_writer_matches_buffered_output_across_buffer_flushes() {
    // A path longer than the writer's buffer, a payload spanning several flushes, and one ending mid word.
    let path = [b'p'; 9000];
    let data: Vec<u8> = (0..20_000u32).map(|i| i.wrapping_mul(131) as u8).collect();
    let entries = [
        ArchiveEntry {
            path: &path,
            data: &data,
        },
        ArchiveEntry {
            path: b"tail",
            data: &data[..8195],
        },
        ArchiveEntry { path: b"", data: b"x" },
    ];
    for engine in [Engine::Older, Engine::Vxace] {
        let mut streamed = Vec::<u8>::new();
        encrypt(entries, engine, &mut streamed).unwrap();
        let mut expected = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
        rpgmad_lib::encrypt_to_slice(entries, engine, &mut expected).unwrap();
        assert_eq!(streamed, expected);

        let mut seen = 0;
        decrypt(
            &mut streamed.as_slice(),
            &mut [0; 9004],
            &mut [Record::default(); 3],
            |name, size, payload| {
                assert_eq!((name, size as usize), (entries[seen].path, entries[seen].data.len()));
                let mut actual = vec![0; size as usize];
                io::read_exact(payload, &mut actual)?;
                assert_eq!(actual, entries[seen].data);
                seen += 1;
                Ok::<_, io::Error>(())
            },
        )
        .unwrap();
        assert_eq!(seen, 3);
    }
}

#[cfg(all(feature = "alloc", not(miri)))]
#[test]
fn fields_straddling_the_writer_buffer_end_match_buffered_output() {
    // The path length moves the next small field (a length, size or terminator) across a multiple of the writer's
    // 8192-byte buffer. Several multiples are swept, so the buffer end is hit for any power-of-two size up to 32 KiB.
    for engine in [Engine::Older, Engine::Vxace] {
        for len in (1..=4).flat_map(|multiple| 8192 * multiple - 22..=8192 * multiple + 8) {
            let path = vec![b'p'; len];
            let entries = [
                ArchiveEntry {
                    path: &path,
                    data: b"abcde",
                },
                ArchiveEntry { path: b"n", data: b"x" },
            ];
            let mut streamed = Vec::<u8>::new();
            encrypt(entries, engine, &mut streamed).unwrap();
            let mut expected = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
            rpgmad_lib::encrypt_to_slice(entries, engine, &mut expected).unwrap();
            assert_eq!(streamed, expected, "path length {len}");

            let mut seen = 0;
            decrypt(
                &mut streamed.as_slice(),
                &mut vec![0; len + 1],
                &mut [Record::default(); 2],
                |name, size, payload| {
                    assert_eq!((name, size as usize), (entries[seen].path, entries[seen].data.len()));
                    let mut actual = vec![0; size as usize];
                    io::read_exact(payload, &mut actual)?;
                    assert_eq!(actual, entries[seen].data);
                    seen += 1;
                    Ok::<_, io::Error>(())
                },
            )
            .unwrap();
            assert_eq!(seen, 2);
        }
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "std")]
#[test]
fn source_read_failure_keeps_its_kind() {
    struct FailsAfterTwo;
    impl EntrySource for FailsAfterTwo {
        fn path(&self) -> &[u8] {
            b"Data/map"
        }
        fn size(&self) -> usize {
            8
        }
        fn open(&self) -> io::Result<impl io::Read> {
            Ok(std::io::Read::chain(&b"ab"[..], FailsNow))
        }
    }
    struct FailsNow;
    impl std::io::Read for FailsNow {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk fault"))
        }
    }

    for engine in [Engine::Older, Engine::Vxace] {
        assert!(matches!(
            encrypt([&FailsAfterTwo], engine, &mut Vec::<u8>::new()),
            Err(EncodeError::Io(err)) if err.kind() == io::ErrorKind::Other
        ));
    }
}

#[test]
fn payload_failure_is_replayed_without_touching_the_reader() {
    struct Flaky<'a> {
        bytes: &'a [u8],
        split: usize,
        calls: usize,
    }
    impl io::Read for Flaky<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            match self.calls {
                // Only the metadata arrives in the first read, so the payload read is the one that fails.
                1 => {
                    let n = buf.len().min(self.split);
                    io::Read::read(&mut self.bytes, &mut buf[..n])
                }
                2 => Err(io::ErrorKind::Other.into()),
                _ => io::Read::read(&mut self.bytes, buf),
            }
        }
    }

    let mut archive_buf = [0; 64];
    let archive = rpgmad_lib::encrypt_to_slice(
        [ArchiveEntry {
            path: b"abc",
            data: b"test",
        }],
        Engine::Older,
        &mut archive_buf,
    )
    .unwrap();
    let split = archive.len() - 4;
    let mut flaky = Flaky {
        bytes: archive,
        split,
        calls: 0,
    };
    let result = decrypt(&mut flaky, &mut [0; 3], &mut [], |_, _, payload| {
        let first = io::Read::read(&mut *payload, &mut [0; 4]).unwrap_err().kind();
        let second = io::Read::read(&mut *payload, &mut [0; 4]).unwrap_err().kind();
        assert_eq!((first, second), (io::ErrorKind::Other, io::ErrorKind::Other));
        Ok::<_, io::Error>(())
    });
    assert!(
        matches!(&result, Err(DecodeError::Io(err)) if err.kind() == io::ErrorKind::Other),
        "{result:?}"
    );
    assert_eq!(flaky.calls, 2);
}

#[test]
fn write_all_retries_interruptions_and_reports_other_errors() {
    struct InterruptOnce(Vec<u8>, bool);
    impl io::Write for InterruptOnce {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.1 {
                self.1 = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
    }
    struct Broken;
    impl io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Other.into())
        }
    }

    let mut writer = InterruptOnce(Vec::new(), false);
    io::write_all(&mut writer, b"abc").unwrap();
    assert_eq!(writer.0, b"abc");
    let broken = io::write_all(&mut Broken, b"abc").unwrap_err();
    assert_eq!(broken.kind(), io::ErrorKind::Other);
}

#[test]
fn read_exact_reports_a_short_stream_as_unexpected_eof() {
    assert_eq!(
        io::read_exact(&mut &b"ab"[..], &mut [0; 3]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn reader_claiming_more_bytes_than_asked_is_invalid_data() {
    struct Liar;
    impl io::Read for Liar {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Ok(buf.len() + 1)
        }
    }

    let result = decrypt(&mut Liar, &mut [], &mut [], |_, _, _| Ok::<_, io::Error>(()));
    assert!(matches!(result, Err(DecodeError::Io(err)) if err.kind() == io::ErrorKind::InvalidData));
}

#[test]
fn overlapping_vxace_table_cut_short_is_truncated() {
    // The overlap is found first, but the table is cut short after it, and the table error comes first (section 6).
    let entries = [
        ArchiveEntry {
            path: b"p",
            data: b"12345678",
        },
        ArchiveEntry {
            path: b"q",
            data: b"abcdefgh",
        },
    ];
    let mut archive = std::vec![0; rpgmad_lib::encrypted_buffer_size(entries, Engine::Vxace)];
    rpgmad_lib::encrypt_to_slice(entries, Engine::Vxace, &mut archive).unwrap();
    // Record 1 starts at 12 + 17; its offset field (key 3) now points into record 0's content.
    archive[29..33].copy_from_slice(&(0x42u32 ^ 3).to_le_bytes());
    archive.truncate(46);

    let result = decrypt(&mut &*archive, &mut [0; 3], &mut [Record::default(); 2], |_, _, _| {
        Ok::<_, ()>(())
    });
    assert!(matches!(
        result,
        Err(DecodeError::Archive(ExtractError::Truncated { offset: 46 }))
    ));
}

#[cfg(feature = "alloc")]
#[test]
fn vxace_path_split_by_a_buffer_flush_matches_buffered_output() {
    // The second path starts at an offset that is not a multiple of 4, so the flush at 8192 splits it unaligned.
    let long = std::vec![b'x'; 9000];
    let entries = [
        ArchiveEntry {
            path: b"abcde",
            data: b"1",
        },
        ArchiveEntry {
            path: &long,
            data: b"2",
        },
    ];
    let mut buffered = std::vec![0; rpgmad_lib::encrypted_buffer_size(entries, Engine::Vxace)];
    let expected = rpgmad_lib::encrypt_to_slice(entries, Engine::Vxace, &mut buffered)
        .unwrap()
        .to_vec();
    let mut streamed = Vec::new();
    encrypt(entries, Engine::Vxace, &mut streamed).unwrap();
    assert_eq!(streamed, expected);
}

#[cfg(feature = "std")]
#[test]
fn seek_encrypt_and_decrypt_match_buffered_without_recording_vxace_entries() {
    let (data_len, path_len) = if cfg!(miri) { (200u32, 64) } else { (17011u32, 8195) };
    let bytes: Vec<u8> = (0..data_len).map(|i| i.wrapping_mul(717) as u8).collect();
    let entries = [
        ArchiveEntry {
            path: &bytes[..path_len],
            data: &bytes,
        },
        ArchiveEntry {
            path: b"second",
            data: b"",
        },
        ArchiveEntry {
            path: b"third",
            data: &bytes[..100],
        },
    ];
    for engine in [Engine::Older, Engine::Vxace] {
        let mut expected = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
        rpgmad_lib::encrypt_to_slice(entries, engine, &mut expected).unwrap();

        let mut cursor = std::io::Cursor::new(Vec::new());
        encrypt_seek(entries, engine, &mut cursor).unwrap();
        assert_eq!(cursor.get_ref(), &expected);

        // Only room for the largest single path (8195 bytes), even though total VX Ace paths exceed it.
        let mut path_buf = vec![0u8; path_len];
        let mut seen = 0;
        cursor.set_position(0);
        decrypt_seek(&mut cursor, &mut path_buf, |path, size, data| {
            assert_eq!(path, entries[seen].path);
            assert_eq!(size as usize, entries[seen].data.len());
            let mut actual = Vec::new();
            std::io::Read::read_to_end(data, &mut actual)?;
            assert_eq!(actual, entries[seen].data);
            seen += 1;
            Ok::<_, std::io::Error>(())
        })
        .unwrap();
        assert_eq!(seen, entries.len());

        // Also test skipping unread payload bytes in decrypt_seek.
        cursor.set_position(0);
        let mut seen = 0;
        decrypt_seek(&mut cursor, &mut path_buf, |path, size, _data| {
            assert_eq!(path, entries[seen].path);
            assert_eq!(size as usize, entries[seen].data.len());
            seen += 1;
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(seen, entries.len());
    }
}

#[cfg(feature = "std")]
#[test]
fn encrypt_seek_rejects_oversized_archives_before_writing() {
    let entry = Source {
        bytes: b"",
        name: b"a",
        size: u32::MAX as usize,
        opens: core::cell::Cell::new(0),
    };
    for engine in [Engine::Older, Engine::Vxace] {
        let mut cursor = std::io::Cursor::new(Vec::new());
        assert!(matches!(
            encrypt_seek([&entry], engine, &mut cursor),
            Err(EncodeError::Archive(EncryptError::TooLarge))
        ));
        assert_eq!(cursor.into_inner().len(), 0);
        assert_eq!(entry.opens.get(), 0);
    }
}

#[cfg(feature = "std")]
#[test]
fn encrypt_seek_works_at_nonzero_cursor_offset() {
    let entries = [ArchiveEntry {
        path: b"a.txt",
        data: b"hello world",
    }];
    for engine in [Engine::Older, Engine::Vxace] {
        let mut expected = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
        rpgmad_lib::encrypt_to_slice(entries, engine, &mut expected).unwrap();

        let mut cursor = std::io::Cursor::new(vec![0xAA; 10]);
        cursor.set_position(10);
        encrypt_seek(entries, engine, &mut cursor).unwrap();
        assert_eq!(&cursor.get_ref()[..10], &[0xAA; 10]);
        assert_eq!(&cursor.get_ref()[10..], &expected);
    }
}

#[cfg(feature = "std")]
#[test]
fn decrypt_seek_checks_single_path_capacity_and_vxace_corruption() {
    let entries = [
        ArchiveEntry {
            path: b"aaaa",
            data: b"1234",
        },
        ArchiveEntry {
            path: b"bbbb",
            data: b"5678",
        },
    ];
    let mut archive = vec![0; rpgmad_lib::encrypted_buffer_size(entries, Engine::Vxace)];
    rpgmad_lib::encrypt_to_slice(entries, Engine::Vxace, &mut archive).unwrap();

    // 4 bytes is enough for each individual path, even though total path bytes is 8.
    let mut cursor = std::io::Cursor::new(&archive);
    decrypt_seek(&mut cursor, &mut [0; 4], |_, _, _| Ok::<_, ()>(())).unwrap();

    // 3 bytes is smaller than the longest single path.
    cursor.set_position(0);
    assert!(matches!(
        decrypt_seek(&mut cursor, &mut [0; 3], |_, _, _| Ok::<_, ()>(())),
        Err(DecodeError::WorkspaceTooSmall)
    ));

    // Corrupt record 1 offset to overlap record 0.
    let mut bad = archive.clone();
    // Record 1 starts at 12 + 16 + 4 = 32; offset field is XORed with key 3.
    bad[32..36].copy_from_slice(&(0x3Cu32 ^ 3).to_le_bytes());
    let mut bad_cursor = std::io::Cursor::new(&bad);
    assert!(matches!(
        decrypt_seek(&mut bad_cursor, &mut [0; 4], |_, _, _| Ok::<_, ()>(())),
        Err(DecodeError::Archive(ExtractError::Corrupt { .. }))
    ));
}

#[cfg(feature = "std")]
#[test]
fn decrypt_seek_refuses_an_empty_payload_past_the_end() {
    // One VX Ace record with key 3: offset 219, size 0, entry key 0x303, a 3-byte path, then the terminator.
    let archive = b"RGSSAD\0\x03\0\0\0\0\xd8\0\0\0\x03\0\0\0\0\x03\0\0\0\0\0\0aR\x02\x03\0\0\0";
    assert!(matches!(
        decrypt_seek(&mut std::io::Cursor::new(archive), &mut [0; 3], |_, _, _| Ok::<_, ()>(
            ()
        )),
        Err(DecodeError::Archive(ExtractError::Truncated { offset: 219 }))
    ));
}

#[cfg(feature = "alloc")]
#[cfg(feature = "std")]
#[test]
fn decrypt_seek_alloc_roundtrips_both_engines() {
    let entries = [
        ArchiveEntry {
            path: b"first/path",
            data: b"payload 1",
        },
        ArchiveEntry {
            path: b"second/path",
            data: b"payload 2",
        },
    ];
    for engine in [Engine::Older, Engine::Vxace] {
        let archive = rpgmad_lib::encrypt_to_vec(entries, engine).unwrap();
        let mut cursor = std::io::Cursor::new(archive);
        let mut seen = 0;
        rpgmad_lib::decrypt_seek_alloc(&mut cursor, |path, _size, data| {
            assert_eq!(path, entries[seen].path);
            let mut actual = Vec::new();
            std::io::Read::read_to_end(data, &mut actual)?;
            assert_eq!(actual, entries[seen].data);
            seen += 1;
            Ok::<_, std::io::Error>(())
        })
        .unwrap();
        assert_eq!(seen, 2);
    }
}

#[cfg(all(feature = "alloc", not(miri)))]
#[test]
fn stream_put_and_data_slice_payload_boundary_flushes_match_buffered() {
    let payload: Vec<u8> = (0..9005u32).map(|i| i.wrapping_mul(97) as u8).collect();
    for engine in [Engine::Older, Engine::Vxace] {
        // Sweep path lengths so put(), put_path(), and put_payload() all straddle the 8192-byte Stream::buf end.
        for path_len in 8180..=8196 {
            let path = vec![b'p'; path_len];
            let entries = [
                ArchiveEntry {
                    path: &path,
                    data: &payload,
                },
                ArchiveEntry {
                    path: b"tail",
                    data: &payload[..8195],
                },
            ];
            let mut streamed = Vec::new();
            encrypt(entries, engine, &mut streamed).unwrap();
            let expected = rpgmad_lib::encrypt_to_vec(entries, engine).unwrap();
            assert_eq!(streamed, expected, "engine={engine:?}, path_len={path_len}");
        }
    }
}

#[test]
fn stream_rejects_data_slice_length_mismatch() {
    struct MismatchedSlice(usize);
    impl EntrySource for MismatchedSlice {
        fn path(&self) -> &[u8] {
            b"abc"
        }
        fn size(&self) -> usize {
            self.0
        }
        fn data_slice(&self) -> Option<&[u8]> {
            Some(b"test")
        }
        fn open(&self) -> io::Result<impl io::Read> {
            Ok(&b"test"[..])
        }
    }

    for engine in [Engine::Older, Engine::Vxace] {
        for size in [3, 5] {
            assert!(matches!(
                encrypt(&[MismatchedSlice(size)], engine, &mut &mut [0u8; 64][..]),
                Err(EncodeError::Archive(EncryptError::ChangedEntries))
            ));
        }
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "std")]
#[test]
fn decrypt_seek_alloc_rejects_vxace_table_payload_overlap() {
    let entry = ArchiveEntry {
        path: b"Data\\a",
        data: b"0123456789",
    };
    let original = rpgmad_lib::encrypt_to_vec([entry], Engine::Vxace).unwrap();
    let key = u32::from_le_bytes(original[8..12].try_into().unwrap())
        .wrapping_mul(9)
        .wrapping_add(3);
    let terminator = 12 + 16 + entry.path.len() as u32;

    // Offset < next_table_pos (inside entry 0's record/path) and inside the 4-byte terminator.
    for bad_offset in [16u32, terminator, terminator + 3] {
        let mut archive = original.clone();
        archive[12..16].copy_from_slice(&(bad_offset ^ key).to_le_bytes());
        let mut cursor = std::io::Cursor::new(archive);
        let mut visited = 0;
        assert!(
            matches!(
                rpgmad_lib::decrypt_seek_alloc(&mut cursor, |_, _, _| {
                    visited += 1;
                    Ok::<_, ()>(())
                }),
                Err(DecodeError::Archive(ExtractError::Corrupt { offset: 12 }))
            ),
            "bad_offset={bad_offset}"
        );
        assert_eq!(visited, 0, "bad_offset={bad_offset}");
    }
}

#[cfg(feature = "std")]
#[test]
fn encrypt_seek_vxace_rejects_changed_entries_between_passes() {
    struct ChangingIter<'a> {
        pass1: &'a [ArchiveEntry<'a>],
        pass2: &'a [ArchiveEntry<'a>],
        index: usize,
        is_clone: bool,
    }

    impl Clone for ChangingIter<'_> {
        fn clone(&self) -> Self {
            Self {
                pass1: self.pass1,
                pass2: self.pass2,
                index: 0,
                is_clone: true,
            }
        }
    }

    impl<'a> Iterator for ChangingIter<'a> {
        type Item = ArchiveEntry<'a>;

        fn next(&mut self) -> Option<Self::Item> {
            let slice = if self.is_clone { self.pass1 } else { self.pass2 };
            let item = slice.get(self.index).copied()?;
            self.index += 1;
            Some(item)
        }
    }

    let one = [ArchiveEntry {
        path: b"aaaa",
        data: b"1234",
    }];
    let two = [
        ArchiveEntry {
            path: b"aaaa",
            data: b"1234",
        },
        ArchiveEntry {
            path: b"bbbb",
            data: b"5678",
        },
    ];
    let shorter_path = [ArchiveEntry {
        path: b"aa",
        data: b"1234",
    }];
    let swapped_a = [
        ArchiveEntry {
            path: b"a",
            data: b"1234",
        },
        ArchiveEntry {
            path: b"b",
            data: b"56",
        },
    ];
    let swapped_b = [
        ArchiveEntry {
            path: b"a",
            data: b"12",
        },
        ArchiveEntry {
            path: b"b",
            data: b"3456",
        },
    ];

    for (pass1, pass2) in [
        (&one[..], &two[..]),
        (&two[..], &one[..]),
        (&one[..], &shorter_path[..]),
        (&swapped_a[..], &swapped_b[..]),
    ] {
        let make_iter = || ChangingIter {
            pass1,
            pass2,
            index: 0,
            is_clone: false,
        };
        let mut cursor = std::io::Cursor::new(Vec::new());
        assert!(matches!(
            encrypt_seek(make_iter(), Engine::Vxace, &mut cursor),
            Err(EncodeError::Archive(EncryptError::ChangedEntries))
        ));
        let mut out = Vec::new();
        assert!(matches!(
            encrypt(make_iter(), Engine::Vxace, &mut out),
            Err(EncodeError::Archive(EncryptError::ChangedEntries))
        ));
    }
}

#[cfg(feature = "std")]
#[test]
fn decrypt_seek_skips_unread_payloads_without_reading_them() {
    struct CountingCursor<'a> {
        inner: std::io::Cursor<&'a [u8]>,
        bytes_read: usize,
    }
    impl std::io::Read for CountingCursor<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.bytes_read += n;
            Ok(n)
        }
    }
    impl std::io::Seek for CountingCursor<'_> {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    // Large enough that skipping by reading would transfer far more than the 8 KiB internal buffer.
    let big = vec![0x5Au8; 64 * 1024];
    let entries = [
        ArchiveEntry {
            path: b"skip_me",
            data: &big,
        },
        ArchiveEntry {
            path: b"read_prefix",
            data: &big,
        },
        ArchiveEntry {
            path: b"keep",
            data: b"final",
        },
    ];
    for engine in [Engine::Older, Engine::Vxace] {
        let mut archive = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
        rpgmad_lib::encrypt_to_slice(entries, engine, &mut archive).unwrap();

        let mut reader = CountingCursor {
            inner: std::io::Cursor::new(&archive),
            bytes_read: 0,
        };
        let mut seen = 0;
        let mut path_buf = [0u8; 16];
        decrypt_seek(&mut reader, &mut path_buf, |path, size, payload| {
            assert_eq!(path, entries[seen].path);
            assert_eq!(size as usize, entries[seen].data.len());
            if seen == 1 {
                let mut prefix = [0u8; 5];
                io::read_exact(payload, &mut prefix)?;
                assert_eq!(prefix, [0x5A; 5]);
            } else if seen == 2 {
                let mut data = [0u8; 5];
                io::read_exact(payload, &mut data)?;
                assert_eq!(&data, b"final");
            }
            seen += 1;
            Ok::<_, io::Error>(())
        })
        .unwrap();
        assert_eq!(seen, 3);
        assert!(
            reader.bytes_read < big.len(),
            "{engine}: read {} bytes while skipping two {} byte payloads",
            reader.bytes_read,
            big.len()
        );
    }

    // Truncated XP/VX payload skipped without reading must still report Truncated at the payload start.
    let single = [ArchiveEntry {
        path: b"a",
        data: b"0123456789",
    }];
    let mut older = vec![0; rpgmad_lib::encrypted_buffer_size(single, Engine::Older)];
    rpgmad_lib::encrypt_to_slice(single, Engine::Older, &mut older).unwrap();
    let payload_start = (older.len() - single[0].data.len()) as u64;
    older.truncate(older.len() - 1);
    let mut cursor = std::io::Cursor::new(older.as_slice());
    assert!(matches!(
        decrypt_seek(&mut cursor, &mut [0; 4], |_, _, _| Ok::<_, ()>(())),
        Err(DecodeError::Archive(ExtractError::Truncated { offset })) if offset == payload_start
    ));
}
