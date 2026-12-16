extern crate std;

use super::*;
use std::{string::ToString, vec::Vec};

#[test]
fn buffered_encryption_rejects_changed_counts_and_sizes() {
    use core::cell::Cell;

    let empty = ArchiveEntry { path: b"", data: b"" };
    let full = ArchiveEntry {
        path: b"",
        data: b"data",
    };
    for engine in [Engine::Older, Engine::Vxace] {
        for (sized, written) in [(Some(full), Some(empty)), (Some(empty), Some(full)), (Some(full), None)] {
            let pass = Cell::new(false);
            let entries = core::iter::once(()).filter_map(|()| if pass.replace(true) { written } else { sized });
            let mut output = [0; 64];
            assert_eq!(
                encrypt_to_slice(entries.clone(), engine, &mut output),
                Err(EncryptError::ChangedEntries)
            );
            #[cfg(feature = "alloc")]
            {
                pass.set(false);
                assert_eq!(encrypt_to_vec(entries, engine), Err(EncryptError::ChangedEntries));
            }
        }
    }

    // The VX Ace table and payload passes must agree even when their total byte counts match.
    let pass = Cell::new(0);
    let entries = core::iter::once_with(|| {
        let current = pass.get();
        pass.set(current + 1);
        if current < 2 {
            full
        } else {
            ArchiveEntry {
                path: b"data",
                data: b"",
            }
        }
    });
    assert_eq!(
        encrypt_to_slice(entries, Engine::Vxace, &mut [0; 64]),
        Err(EncryptError::ChangedEntries)
    );

    let sixteen = ArchiveEntry {
        path: b"",
        data: &[0; 16],
    };
    let eight = ArchiveEntry {
        path: b"",
        data: &[0; 8],
    };
    // One list per pass: sizing, then for VX Ace the table, then the contents.
    let cases: [(Engine, &[&[ArchiveEntry]]); 4] = [
        // The dropped content is empty, so only the entry count gives it away.
        (Engine::Vxace, &[&[full, empty], &[full, empty], &[full]]),
        // Two entries take exactly the bytes of the one that was counted.
        (Engine::Older, &[&[sixteen], &[empty, eight]]),
        // An extra table record takes exactly the bytes of the counted content.
        (Engine::Vxace, &[&[sixteen], &[empty, empty], &[empty]]),
        // An extra entry among the contents only.
        (Engine::Vxace, &[&[full], &[full], &[full, empty]]),
    ];
    for (case, (engine, passes)) in cases.into_iter().enumerate() {
        let pass = Cell::new(0);
        let entries = core::iter::once(()).flat_map(|()| passes[pass.replace(pass.get() + 1)].iter().copied());
        assert_eq!(
            encrypt_to_slice(entries.clone(), engine, &mut [0; 128]),
            Err(EncryptError::ChangedEntries),
            "case {case}"
        );
        #[cfg(feature = "alloc")]
        {
            pass.set(0);
            assert_eq!(
                encrypt_to_vec(entries, engine),
                Err(EncryptError::ChangedEntries),
                "case {case}"
            );
        }
    }
}

#[cfg(target_pointer_width = "32")]
#[test]
fn buffered_size_respects_32_bit_slice_limit() {
    let size = archive_size(Engine::Older, [(0, 3 << 30)].into_iter()).unwrap();
    assert_eq!(buffered_size(size), Err(EncryptError::TooLarge));
    assert_eq!(buffered_size(i32::MAX as u32), Ok(i32::MAX as usize));
}

#[test]
fn older_jump_matches_repeated_steps() {
    let mut key = OLDER_DECRYPTION_KEY;
    for distance in 0..4096 {
        let (multiplier, addend) = older_jump(distance);
        assert_eq!(OLDER_DECRYPTION_KEY.wrapping_mul(multiplier).wrapping_add(addend), key);
        key = step_older(key);
    }
}

/// The byte-at-a-time definition of `Cipher::xor_data`.
fn xor_data_reference(mut key: u32, data: &mut [u8]) {
    for (index, byte) in data.iter_mut().enumerate() {
        if index != 0 && index % 4 == 0 {
            key = key.wrapping_mul(7).wrapping_add(3);
        }
        *byte ^= key.to_le_bytes()[index % 4];
    }
}

#[test]
fn xor_data_matches_reference_for_every_remainder() {
    for len in 0..200_u8 {
        let original: Vec<u8> = (0..len).map(|byte| byte.wrapping_mul(37).wrapping_add(11)).collect();

        let (mut fast, mut slow) = (original.clone(), original.clone());
        Cipher::xor_data(0xDEAD_CAFE, &mut fast);
        xor_data_reference(0xDEAD_CAFE, &mut slow);
        assert_eq!(fast, slow, "length {len}");

        Cipher::xor_data(0xDEAD_CAFE, &mut fast);
        assert_eq!(fast, original, "length {len} must xor back");
    }
}

#[test]
fn path_components_accept_plain_relative_paths() {
    let entry = ArchiveEntry {
        path: b"Graphics\\Actors/Actor1.png",
        data: b"",
    };
    let components: Vec<_> = entry.path_components().unwrap().collect();
    assert_eq!(components, [&b"Graphics"[..], b"Actors", b"Actor1.png"]);
}

#[test]
fn path_components_keep_non_ascii_names() {
    let entry = ArchiveEntry {
        path: "Pictures\\表紙.png".as_bytes(),
        data: b"",
    };
    let components: Vec<_> = entry.path_components().unwrap().collect();
    assert_eq!(components, [&b"Pictures"[..], "表紙.png".as_bytes()]);

    // A folder name right before the separator. In Shift JIS, 表 ends in the byte of `\`, but its UTF-8 bytes don't.
    let entry = ArchiveEntry {
        path: "表\\a.png".as_bytes(),
        data: b"",
    };
    let components: Vec<_> = entry.path_components().unwrap().collect();
    assert_eq!(components, ["表".as_bytes(), &b"a.png"[..]]);
}

#[test]
fn path_components_reject_escaping_paths() {
    for path in [
        &b""[..],
        b"..\\x",
        b"a\\..\\..\\x",
        b"a/./b",
        b"\\absolute",
        b"/absolute",
        b"trailing\\",
        b"double\\\\separator",
        b"C:\\Windows\\x",
        b"file.txt:stream",
        b"nul\0byte",
    ] {
        assert!(ArchiveEntry { path, data: b"" }.path_components().is_none(), "{path:?}");
    }
}

#[test]
fn path_components_reject_names_windows_cannot_store() {
    for path in [
        &b"CON"[..],
        b"nul",
        b"Nul.txt",
        b"con.tar.gz",
        b"aux .txt",
        b"COM1",
        b"com9.png",
        b"LPT5",
        b"CONIN$",
        b"conout$.log",
        b"COM\xC2\xB9",
        b"lpt\xC2\xB3.bin",
        b"Data\\NUL",
        b"dot.",
        b"dot..",
        b"space ",
        b"Data\\file.txt.",
        b"what?",
        b"star*",
        b"pipe|",
        b"less<",
        b"quo\"te",
        b"ctl\x01",
        b"tab\t",
    ] {
        assert!(ArchiveEntry { path, data: b"" }.path_components().is_none(), "{path:?}");
    }
}

#[test]
fn path_components_accept_names_that_only_look_like_devices() {
    for path in [
        "CONSOLE.txt",
        "NULL.png",
        "COM0.dat",
        "COM10.dat",
        "LPT.txt",
        "CON_1.png",
        "a.b.CON",
        "Data/.hidden",
    ] {
        assert!(
            ArchiveEntry {
                path: path.as_bytes(),
                data: b""
            }
            .path_components()
            .is_some(),
            "{path}"
        );
    }
}

#[test]
fn engine_from_extension() {
    assert_eq!(Engine::from_extension("rgssad"), Some(Engine::Older));
    assert_eq!(Engine::from_extension("RGSS2A"), Some(Engine::Older));
    assert_eq!(Engine::from_extension("rgss3a"), Some(Engine::Vxace));
    assert_eq!(Engine::from_extension("zip"), None);
}

// Hand-builds archives of over a million entries, which takes hours under Miri.
#[cfg(not(miri))]
#[test]
fn archives_over_the_entry_limit_are_rejected() {
    let entry = ArchiveEntry { path: b"", data: b"" };
    let over_limit = || std::iter::repeat_n(entry, MAX_ENTRIES + 1);

    // The encoder refuses before it looks at the buffer, so an empty one is enough.
    assert_eq!(
        encrypt_to_slice(over_limit(), Engine::Older, &mut []),
        Err(EncryptError::TooManyEntries)
    );
    assert_eq!(
        encrypt_to_slice(over_limit(), Engine::Vxace, &mut []),
        Err(EncryptError::TooManyEntries)
    );
    assert_eq!(encrypted_buffer_size(over_limit(), Engine::Vxace), usize::MAX);

    // The encoder won't write these, so they're built by hand. An empty XP/VX entry is two `u32`s, each xored with
    // the key, and the key steps after each one.
    let mut older = b"RGSSAD\0\x01".to_vec();
    let mut key = OLDER_DECRYPTION_KEY;
    for _ in 0..2 * (MAX_ENTRIES + 1) {
        older.extend_from_slice(&key.to_le_bytes());
        key = step_older(key);
    }

    // A zero seed gives VX Ace key 3. A record is offset, size, entry key and path length, each xored with it.
    // Its offset must be nonzero, since a zero offset ends the table.
    let mut vxace = b"RGSSAD\0\x03".to_vec();
    vxace.extend_from_slice(&[0; 4]);
    for _ in 0..=MAX_ENTRIES {
        for field in [1, 0, 0, 0] {
            vxace.extend_from_slice(&(field ^ 3u32).to_le_bytes());
        }
    }
    vxace.extend_from_slice(&3u32.to_le_bytes());

    // The streaming decoder stops at the same entry, given room for every record it could keep.
    let mut records = std::vec![Record::default(); MAX_ENTRIES];
    for mut archive in [older, vxace] {
        let streamed = archive.clone();
        assert_eq!(decrypt_in_place(&mut archive).err(), Some(ExtractError::TooManyEntries));
        let result = decrypt(&mut streamed.as_slice(), &mut [], &mut records, |_, _, _| {
            Ok::<(), ()>(())
        });
        assert!(matches!(
            result,
            Err(DecodeError::Archive(ExtractError::TooManyEntries))
        ));
    }

    #[cfg(feature = "std")]
    {
        struct NullSeekWriter(u64);
        impl io::Write for NullSeekWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0 += buf.len() as u64;
                Ok(buf.len())
            }
        }
        impl io::Seek for NullSeekWriter {
            fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
                match pos {
                    io::SeekFrom::Start(n) => self.0 = n,
                    io::SeekFrom::Current(d) => self.0 = self.0.saturating_add_signed(d),
                    io::SeekFrom::End(_) => unimplemented!(),
                }
                Ok(self.0)
            }
        }

        for engine in [Engine::Older, Engine::Vxace] {
            let result = encrypt_seek(over_limit(), engine, &mut NullSeekWriter(0));
            assert!(matches!(
                result,
                Err(EncodeError::Archive(EncryptError::TooManyEntries))
            ));
        }

        let data_offset = (12 + 16 * (MAX_ENTRIES + 1) + 4) as u32;
        let mut vxace_over = b"RGSSAD\0\x03".to_vec();
        vxace_over.extend_from_slice(&[0; 4]);
        for _ in 0..=MAX_ENTRIES {
            for field in [data_offset, 0, 0, 0] {
                vxace_over.extend_from_slice(&(field ^ 3u32).to_le_bytes());
            }
        }
        vxace_over.extend_from_slice(&3u32.to_le_bytes());
        assert!(matches!(
            decrypt_seek(&mut std::io::Cursor::new(&vxace_over), &mut [], |_, _, _| Ok::<(), ()>(
                ()
            )),
            Err(DecodeError::Archive(ExtractError::TooManyEntries))
        ));
    }
}

#[cfg(not(miri))]
#[test]
fn sizing_stops_at_the_first_excess_entry() {
    let lengths = (0..=MAX_ENTRIES).map(|_| (0, 0)).chain(core::iter::once_with(|| {
        panic!("sizing continued past the entry limit");
    }));
    assert_eq!(archive_size(Engine::Older, lengths), Err(EncryptError::TooManyEntries));
}

#[cfg(feature = "std")]
#[test]
fn declared_sizes_past_the_end_are_truncated() {
    // XP/VX archives whose first entry claims the given sizes, with nothing after them.
    let older = |sizes: &[u32]| {
        let mut archive = b"RGSSAD\0\x01".to_vec();
        let mut key = OLDER_DECRYPTION_KEY;
        for size in sizes {
            archive.extend_from_slice(&(*size ^ key).to_le_bytes());
            key = step_older(key);
        }
        archive
    };

    // A path size, and a data size behind an empty path.
    for mut archive in [older(&[u32::MAX]), older(&[0, u32::MAX])] {
        assert!(matches!(
            decrypt_in_place(&mut archive),
            Err(ExtractError::Truncated { .. })
        ));
    }
}

#[test]
fn vxace_entry_starting_inside_the_previous_one_is_corrupt() {
    let entries = [
        ArchiveEntry {
            path: b"Graphics\\a.png",
            data: b"0123456789",
        },
        ArchiveEntry {
            path: b"c",
            data: b"xyz",
        },
    ];
    let mut archive = std::vec![0; encrypted_buffer_size(entries, Engine::Vxace)];
    encrypt_to_slice(entries, Engine::Vxace, &mut archive).unwrap();

    // The second record starts after the first record's 16-byte header and its path.
    let key = vxace_table_key(&archive);
    let second = 12 + 16 + entries[0].path.len();

    // One byte into the first entry's 10-byte content.
    let first_offset = u32::from_le_bytes(archive[12..16].try_into().unwrap()) ^ key;
    archive[second..second + 4].copy_from_slice(&((first_offset + 1) ^ key).to_le_bytes());

    assert_eq!(
        decrypt_in_place(&mut archive).err(),
        Some(ExtractError::Corrupt { offset: second as u64 })
    );
}

/// The key a VX Ace table is xored with, derived from the seed after the header.
fn vxace_table_key(archive: &[u8]) -> u32 {
    u32::from_le_bytes(archive[8..12].try_into().unwrap())
        .wrapping_mul(9)
        .wrapping_add(3)
}

#[test]
fn vxace_content_starting_inside_the_table_is_corrupt() {
    let entry = ArchiveEntry {
        path: b"Data\\a",
        data: b"0123456789",
    };
    let mut original = std::vec![0; encrypted_buffer_size([entry], Engine::Vxace)];
    encrypt_to_slice([entry], Engine::Vxace, &mut original).unwrap();
    let key = vxace_table_key(&original);
    let terminator = 12 + 16 + entry.path.len() as u32;

    let corrupt = Err(ExtractError::Corrupt { offset: 12 });
    // Inside the record, on the last byte of the terminating offset, and right after it.
    for (offset, expected) in [
        (16, corrupt.clone()),
        (terminator + 3, corrupt),
        (terminator + 4, Ok(1)),
    ] {
        let mut archive = original.clone();
        archive[12..16].copy_from_slice(&(offset ^ key).to_le_bytes());

        assert_eq!(
            decrypt_in_place(&mut archive).map(Iterator::count),
            expected,
            "offset {offset}"
        );
    }
}

#[test]
fn vxace_table_errors_take_precedence_over_content_errors() {
    let entries = [
        ArchiveEntry {
            path: b"a",
            data: b"xyz",
        },
        ArchiveEntry {
            path: b"b",
            data: b"xyz",
        },
    ];
    let mut archive = std::vec![0; encrypted_buffer_size(entries, Engine::Vxace)];
    encrypt_to_slice(entries, Engine::Vxace, &mut archive).unwrap();

    // The first entry's content and the second entry's path are both past the end.
    let past_end = (archive.len() as u32 + 1) ^ vxace_table_key(&archive);
    let second = 12 + 16 + entries[0].path.len();
    archive[12..16].copy_from_slice(&past_end.to_le_bytes());
    archive[second + 12..second + 16].copy_from_slice(&past_end.to_le_bytes());
    let second_path = second as u64 + 16;

    assert_eq!(
        decrypt_in_place(&mut archive).err(),
        Some(ExtractError::Truncated { offset: second_path })
    );
}

#[test]
fn engine_names() {
    assert_eq!(Engine::Older.to_string(), "XP/VX");
    assert_eq!(Engine::Vxace.to_string(), "VXAce");
}

#[test]
fn take_refuses_to_split_past_the_end_and_leaves_the_slice_alone() {
    let mut bytes = [1, 2, 3];
    let mut buf: &mut [u8] = &mut bytes;
    assert_eq!(take(&mut buf, 4), None);
    assert_eq!(buf, [1, 2, 3]);
    assert_eq!(take(&mut buf, 3), Some(&mut [1, 2, 3][..]));
}

#[cfg(feature = "alloc")]
#[test]
fn decrypt_alloc_rejects_vxace_overlap_and_in_table_offsets() {
    let entries = [
        ArchiveEntry {
            path: b"Graphics\\a.png",
            data: b"0123456789",
        },
        ArchiveEntry {
            path: b"c",
            data: b"xyz",
        },
    ];
    let mut archive = std::vec![0; encrypted_buffer_size(entries, Engine::Vxace)];
    encrypt_to_slice(entries, Engine::Vxace, &mut archive).unwrap();
    let key = vxace_table_key(&archive);

    // Entry 1's offset overlaps entry 0's payload.
    let mut overlapping = archive.clone();
    let second = 12 + 16 + entries[0].path.len();
    let first_offset = u32::from_le_bytes(overlapping[12..16].try_into().unwrap()) ^ key;
    overlapping[second..second + 4].copy_from_slice(&((first_offset + 1) ^ key).to_le_bytes());
    assert!(matches!(
        decrypt_alloc(&mut overlapping.as_slice(), |_, _, _| Ok::<_, ()>(())),
        Err(DecodeError::Archive(ExtractError::Corrupt { offset })) if offset == second as u64
    ));

    // Entry 0's offset points inside the VX Ace entry table (0 < offset < buf.pos).
    let mut in_table = archive;
    in_table[12..16].copy_from_slice(&(16u32 ^ key).to_le_bytes());
    assert!(matches!(
        decrypt_alloc(&mut in_table.as_slice(), |_, _, _| Ok::<_, ()>(())),
        Err(DecodeError::Archive(ExtractError::Corrupt {
            offset: VXACE_TABLE_START
        }))
    ));
}

#[test]
fn write_all_rejects_oversized_write_count() {
    struct OversizedWriter;
    impl io::Write for OversizedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len() + 1)
        }
    }
    let err = io::write_all(&mut OversizedWriter, b"abc").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}
