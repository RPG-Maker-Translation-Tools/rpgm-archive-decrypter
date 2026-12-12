// Borrowing arrays and `Vec`s is on purpose: it is the common way to call the generic functions.
#![allow(clippy::needless_borrows_for_generic_args, clippy::pedantic, clippy::nursery)]

mod common;

#[cfg(all(feature = "alloc", not(miri)))]
use marshal_rs::load;
#[cfg(feature = "alloc")]
use rpgmad_lib::encrypt_to_vec;
use rpgmad_lib::{
    ArchiveEntry, EncryptError, Engine, ExtractError, decrypt_in_place, encrypt_to_slice, encrypted_buffer_size,
};
#[cfg(all(feature = "alloc", not(miri)))]
use std::{fs::read, path::PathBuf};

const ENGINES: [Engine; 2] = [Engine::Older, Engine::Vxace];

#[cfg(all(feature = "alloc", not(miri)))]
fn is_valid_png(buf: &[u8]) -> bool {
    buf.starts_with(b"\x89PNG\r\n\x1a\n")
}

#[cfg(all(feature = "alloc", not(miri)))]
fn is_decrypted_valid(decrypted_entries: &[ArchiveEntry]) -> Result<(), String> {
    for entry in decrypted_entries {
        let path = std::str::from_utf8(entry.path).unwrap();
        let ext = path.rsplit_once('.').unwrap().1;

        if ["rvdata", "rxdata", "rvdata2"].contains(&ext) {
            if load(entry.data).is_err() {
                return Err(format!(
                    "Decrypting RPG Maker data file {} failed.",
                    PathBuf::from(String::from_utf8_lossy(entry.path).into_owned()).display()
                ));
            }
        } else if ext == "png" && !is_valid_png(entry.data) {
            return Err(format!(
                "Decrypting RPG Maker image {} failed.",
                PathBuf::from(String::from_utf8_lossy(entry.path).into_owned()).display()
            ));
        };
    }

    Ok(())
}

#[cfg(feature = "alloc")]
fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

// Not just the length: what comes out of `encrypt_to_slice` must decrypt to what went in, for archives the game engine wrote.
#[cfg(all(feature = "alloc", not(miri)))]
#[test]
fn encrypt_real_archives_round_trips() {
    for (path, engine) in [
        ("./tests/Game.rgss3a", Engine::Vxace),
        ("./tests/Game.rgss2a", Engine::Older),
    ] {
        let original = read(path).unwrap();
        let mut archive_content = original.clone();
        let decrypted_files = decrypt_in_place(&mut archive_content).unwrap().collect::<Vec<_>>();
        is_decrypted_valid(&decrypted_files).unwrap();

        let mut encrypted = encrypt_to_vec(&decrypted_files, engine).unwrap();
        assert_eq!(encrypted.len(), original.len());
        // XP/VX has no per-entry keys, so the same entries always encode to the game's own bytes. VX Ace stores a
        // key per entry, which `encrypt_to_slice` writes as zero, so only its length is fixed.
        if engine.is_older() {
            assert!(encrypted == original, "{path}");
        }
        assert_eq!(
            decrypt_in_place(&mut encrypted).unwrap().collect::<Vec<_>>(),
            decrypted_files,
            "{path}"
        );
    }
}

const TINY_ENTRIES: [ArchiveEntry; 3] = [
    ArchiveEntry {
        path: b"Graphics/a.png",
        data: b"0123456789",
    },
    ArchiveEntry {
        path: b"Data/b.rvdata2",
        data: b"",
    },
    ArchiveEntry {
        path: b"c",
        data: b"xyz",
    },
];

#[cfg(feature = "alloc")]
fn tiny_archive(engine: Engine) -> Vec<u8> {
    encrypt_to_vec(&TINY_ENTRIES, engine).unwrap()
}

// Produced by an independent encoder (an implementation of the format description, not of this crate), so that an
// error which is symmetric between `encrypt_to_slice` and `decrypt_in_place` can't hide.
#[cfg(feature = "alloc")]
#[test]
fn golden_archives() {
    let older = "5247535341440001f0caaddeb2c49c9eedcfeead3af733becbe1a7264f398e3f18a2015210cf4eebb00e2a91711749cfea04e3ec23323cfa8474edb4a89b7ff29c4116356a0a8f059e32";
    let vxace = "5247535341440003000000006a00000009000000000000000d000000447261706b6963732c612e706d677000000003000000000000000d000000476174612c622e72756461746232700000000000000000000000020000006003000000000000000000000000000000333132332c35363793397b797a";

    assert_eq!(tiny_archive(Engine::Older), unhex(older));
    assert_eq!(tiny_archive(Engine::Vxace), unhex(vxace));

    for (hex, engine) in [(older, Engine::Older), (vxace, Engine::Vxace)] {
        let mut archive = unhex(hex);
        assert_eq!(
            decrypt_in_place(&mut archive).unwrap().collect::<Vec<_>>(),
            TINY_ENTRIES,
            "{engine}"
        );
    }
}

#[cfg(feature = "alloc")]
#[test]
fn entries_know_their_length() {
    for engine in ENGINES {
        let mut encrypted = tiny_archive(engine);
        let mut entries = decrypt_in_place(&mut encrypted).unwrap();

        for left in (0..=TINY_ENTRIES.len()).rev() {
            assert_eq!(entries.len(), left);
            assert_eq!(entries.size_hint(), (left, Some(left)));
            assert_eq!(entries.next().is_some(), left != 0);
        }
        assert!(entries.next().is_none());
    }
}

#[cfg(feature = "alloc")]
#[test]
fn archives_without_entries() {
    for engine in ENGINES {
        let mut archive = encrypt_to_vec(&[] as &[ArchiveEntry], engine).unwrap();
        assert_eq!(archive.len(), encrypted_buffer_size(&[] as &[ArchiveEntry], engine));
        assert_eq!(decrypt_in_place(&mut archive).unwrap().count(), 0);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn encrypt_overwrites_whole_buffer() {
    for engine in ENGINES {
        let mut dirty = vec![0xAA; encrypted_buffer_size(&TINY_ENTRIES, engine)];
        encrypt_to_slice(&TINY_ENTRIES, engine, &mut dirty).unwrap();

        assert_eq!(dirty, tiny_archive(engine));
    }
}

#[cfg(feature = "alloc")]
#[test]
fn encrypt_accepts_owned_entries_and_mapped_iterators() {
    let paths = [b"a".to_vec(), b"bc".to_vec()];

    for engine in ENGINES {
        let borrowed = [
            ArchiveEntry {
                path: &paths[0],
                data: b"1",
            },
            ArchiveEntry {
                path: &paths[1],
                data: b"22",
            },
        ];
        let from_slice = encrypt_to_vec(&borrowed, engine).unwrap();
        // Bytes from the independent encoder, so a bug that the encoder has with every input form can't hide.
        let literal = if engine.is_older() {
            "5247535341440001ffcaadde94b7da439fccfffada5a8ce6a44966bbbf31"
        } else {
            "5247535341440003000000003c0000000200000000000000020000006243000000010000000000000001000000616303000000000000000000000000000000323132"
        };
        assert_eq!(from_slice, unhex(literal));

        assert_eq!(encrypt_to_vec(borrowed, engine).unwrap(), from_slice);
        assert_eq!(
            encrypt_to_vec(paths.iter().map(|path| ArchiveEntry { path, data: &path[..1] }), engine).unwrap(),
            encrypt_to_vec(
                [
                    ArchiveEntry { path: b"a", data: b"a" },
                    ArchiveEntry {
                        path: b"bc",
                        data: b"b"
                    }
                ],
                engine
            )
            .unwrap()
        );
    }
}

// The same entries as the reference decoder, or a rejection where it rejects.
#[cfg(feature = "alloc")]
fn assert_matches_reference(data: &mut [u8]) {
    let expected = common::reference::reference(data);
    let actual = decrypt_in_place(data).ok().map(|entries| {
        entries
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect::<Vec<_>>()
    });
    assert_eq!(actual, expected);
}

#[cfg(feature = "alloc")]
#[test]
fn malformed_archives_match_the_reference() {
    assert_eq!(
        decrypt_in_place(&mut []).err(),
        Some(ExtractError::Truncated { offset: 0 })
    );

    for engine in ENGINES {
        let archive = tiny_archive(engine);

        for len in 0..archive.len() {
            let mut prefix = archive[..len].to_vec();
            assert_matches_reference(&mut prefix);
        }

        // Every 4-byte window from byte 8 on, each set to the maximum.
        for pos in 8..archive.len() {
            let mut corrupted = archive.clone();
            corrupted[pos..].iter_mut().take(4).for_each(|byte| *byte = 0xFF);
            assert_matches_reference(&mut corrupted);
        }
    }
}

#[test]
fn invalid_headers_are_reported() {
    assert_eq!(
        decrypt_in_place(&mut [0; 8]).err(),
        Some(ExtractError::InvalidHeader([0; 7]))
    );
    assert_eq!(
        decrypt_in_place(&mut b"RGSSAD\0\x02".to_vec()).err(),
        Some(ExtractError::InvalidEngine(2))
    );
}

#[cfg(feature = "alloc")]
#[test]
fn older_archive_with_trailing_bytes_is_truncated() {
    let mut archive = tiny_archive(Engine::Older);
    archive.push(0);

    // The trailing byte starts a path size that doesn't fit.
    let offset = (archive.len() - 1) as u64;
    assert_eq!(
        decrypt_in_place(&mut archive).err(),
        Some(ExtractError::Truncated { offset })
    );
}

#[cfg(feature = "alloc")]
#[test]
fn vxace_without_a_table_reports_where_it_ends() {
    let archive = tiny_archive(Engine::Vxace);

    // The key starts at byte 8, the table at byte 12.
    for (len, offset) in [(8, 8), (11, 8), (12, 12)] {
        let mut cut = archive[..len].to_vec();
        assert_eq!(
            decrypt_in_place(&mut cut).err(),
            Some(ExtractError::Truncated { offset }),
            "length {len}"
        );
    }
}

#[cfg(feature = "alloc")]
#[test]
fn truncated_archives_report_where_they_end() {
    for engine in ENGINES {
        let archive = tiny_archive(engine);

        // The last entry's three data bytes are the end of the archive, losing one makes them not fit.
        let offset = (archive.len() - TINY_ENTRIES[2].data.len()) as u64;
        let mut cut = archive[..archive.len() - 1].to_vec();
        assert_eq!(
            decrypt_in_place(&mut cut).err(),
            Some(ExtractError::Truncated { offset }),
            "{engine}"
        );
    }
}

#[test]
fn encrypt_rejects_small_buffer() {
    for engine in ENGINES {
        let mut encrypted = vec![0; encrypted_buffer_size(&TINY_ENTRIES, engine) - 1];

        assert_eq!(
            encrypt_to_slice(&TINY_ENTRIES, engine, &mut encrypted),
            Err(EncryptError::BufferTooSmall)
        );
    }
}

// The serialized form is pinned too, since callers may store it.
#[cfg(feature = "serde")]
#[test]
fn errors_round_trip_through_serde() {
    fn check<T>(error: T, json: &str)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        assert_eq!(serde_json::to_string(&error).unwrap(), json);
        assert_eq!(serde_json::from_str::<T>(json).unwrap(), error);
    }

    check(
        ExtractError::InvalidHeader(*b"RGSSAD!"),
        r#"{"InvalidHeader":[82,71,83,83,65,68,33]}"#,
    );
    check(ExtractError::InvalidEngine(2), r#"{"InvalidEngine":2}"#);
    // Offsets are 64-bit on every target.
    check(
        ExtractError::Truncated { offset: 1 << 32 },
        r#"{"Truncated":{"offset":4294967296}}"#,
    );
    check(ExtractError::Corrupt { offset: 12 }, r#"{"Corrupt":{"offset":12}}"#);
    check(ExtractError::TooManyEntries, r#""TooManyEntries""#);

    check(EncryptError::TooLarge, r#""TooLarge""#);
    check(EncryptError::BufferTooSmall, r#""BufferTooSmall""#);
    check(EncryptError::TooManyEntries, r#""TooManyEntries""#);
    check(EncryptError::ChangedEntries, r#""ChangedEntries""#);
}

// Zeroed memory is only committed when touched, so a few of these cost nothing and never get read.
#[cfg(target_pointer_width = "64")]
#[cfg(feature = "alloc")]
#[test]
fn archives_over_4_gib_are_too_large() {
    let big = vec![0u8; 1 << 30];
    let entries = [ArchiveEntry { path: b"a", data: &big }; 5];

    for engine in ENGINES {
        assert!(encrypted_buffer_size(&entries, engine) > u32::MAX as usize);
        assert_eq!(encrypt_to_slice(&entries, engine, &mut []), Err(EncryptError::TooLarge));
        assert_eq!(encrypt_to_vec(&entries, engine), Err(EncryptError::TooLarge));
    }
}
