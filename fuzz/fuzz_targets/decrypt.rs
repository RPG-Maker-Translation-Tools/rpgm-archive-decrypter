//! Decrypts the input, checking every path's safety, and compares the library's parsers and encoders with a small, safe,
//! allocating decoder written from the format description. Both reject the input, or both produce the same entries.
//! Every decoder runs: in place, streaming and seeking, with growing and with fixed workspaces, reading whole payloads
//! or only a prefix of them.
#[path = "knobs.rs"]
mod knobs;
#[path = "../../tests/common/reference.rs"]
mod reference;

use knobs::Knobs;
use reference::{Entries, Trickle, reference, reference_encode};
use rpgmad_lib::{
    ArchiveEntry, DecodeError, Engine, EntrySource, Payload, Record, decrypt, decrypt_in_place, decrypt_seek,
    decrypt_seek_alloc, encrypt_seek, encrypt_to_vec, encrypt_with_key,
};
use std::io::{Cursor, Read};
use std::mem::MaybeUninit;
use std::path::{Component, Path};

fn main() {
    afl::fuzz!(|data: &[u8]| {
        check_paths(data);
        differential(data);
    });
}

/// Whether Windows can store `name` as a plain file.
fn storable(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let numbered = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|digit| {
            matches!(
                digit,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });

    !name.contains(|char: char| char < ' ' || "<>\"|?*:".contains(char))
        && !name.ends_with(['.', ' '])
        && !numbered
        && !["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str())
}

/// Checks the `components` returned for `path` against how `std::path` reads it once every `\` is a `/`.
fn check_components(path: &[u8], components: Option<Vec<&[u8]>>) {
    let normalized: Vec<u8> = path
        .iter()
        .map(|&byte| if byte == b'\\' { b'/' } else { byte })
        .collect();
    // Lossy decoding keeps every ASCII byte, so it changes neither where names end nor which ones are plain.
    let text = String::from_utf8_lossy(&normalized);
    // `None` if there's a root, a prefix, `.` or `..`.
    let names: Option<Vec<&str>> = Path::new(&*text)
        .components()
        .map(|component| match component {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect();
    // `Path` skips empty and inner `.` names, so the names must also join back into the whole path. It allows names
    // Windows can't store, which the library refuses.
    let plain =
        !text.is_empty() && names.is_some_and(|names| names.join("/") == text && names.into_iter().all(storable));

    match components {
        Some(components) => {
            assert!(plain, "accepted an unsafe path: {path:?}");
            assert_eq!(components.join(&b'/'), normalized, "path: {path:?}");
            assert!(
                components.iter().all(|part| !part.contains(&b'/')),
                "unsplit path: {path:?}"
            );
        }
        None => assert!(!plain, "refused a plain path: {path:?}"),
    }
}

fn check_paths(data: &[u8]) {
    // The decrypter works in place, so it needs an owned mutable copy.
    let mut buf = data.to_vec();
    if let Ok(entries) = decrypt_in_place(&mut buf) {
        let expected = entries.len();
        let mut seen = 0;
        for entry in entries {
            std::hint::black_box((entry.path, entry.data));
            check_components(entry.path, entry.path_components().map(Iterator::collect));
            seen += 1;
        }
        assert_eq!(seen, expected, "entry count must match what validation counted");
    }
}

struct Source<'a>(ArchiveEntry<'a>);

impl EntrySource for Source<'_> {
    fn path(&self) -> &[u8] {
        self.0.path
    }

    fn size(&self) -> usize {
        self.0.data.len()
    }

    fn open(&self) -> rpgmad_lib::io::Result<impl rpgmad_lib::io::Read> {
        Ok(self.0.data)
    }
}

fn differential(data: &[u8]) {
    let mut knobs = Knobs::new(data, 0);
    let mut buffer = data.to_vec();
    let mine = decrypt_in_place(&mut buffer).ok().map(|entries| {
        let len = entries.len();
        let entries: Entries = entries
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect();
        assert_eq!(entries.len(), len);
        entries
    });

    let expected = reference(data);
    let mut streamed = Entries::new();
    let mut input = Trickle {
        inner: data,
        seed: data.len(),
        reads: 0,
    };
    let result = rpgmad_lib::decrypt_alloc(&mut input, |path, _, reader| {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        streamed.push((path.to_vec(), bytes));
        Ok::<_, std::io::Error>(())
    });
    assert_eq!(result.ok().map(|()| streamed), expected);
    assert_eq!(mine, expected, "input: {data:?}");

    let mut input = Trickle {
        inner: Cursor::new(data),
        seed: data.len(),
        reads: 0,
    };
    let mut seeked = Entries::new();
    let result = decrypt_seek_alloc(&mut input, |path, _, reader| {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        seeked.push((path.to_vec(), bytes));
        Ok::<_, std::io::Error>(())
    });
    assert_eq!(result.ok().map(|()| seeked), expected, "seeking decoder");

    fixed_workspaces(data, expected.as_ref());

    // Encoding the parsed entries must match the reference encoder. An XP/VX input must also come back byte for byte,
    // since it has no per-entry keys and the parse accepted nothing the encoder doesn't write.
    if let Some(entries) = &mine {
        let borrowed: Vec<ArchiveEntry> = entries.iter().map(|(path, data)| ArchiveEntry { path, data }).collect();
        let sources: Vec<_> = borrowed.iter().copied().map(Source).collect();

        for (engine, id) in [(Engine::Older, 1), (Engine::Vxace, 3)] {
            let mut encoded = encrypt_to_vec(&borrowed, engine).unwrap();
            assert!(
                encoded == reference_encode(entries, id),
                "{engine} encoder differs from the reference.\ninput: {data:?}"
            );

            let mut streamed = Vec::new();
            rpgmad_lib::encrypt(&sources, engine, &mut streamed).unwrap();
            assert_eq!(streamed, encoded);
            if engine.is_older() && data.get(7) == Some(&1) {
                assert!(encoded == data, "XP/VX re-encode changed the input.\ninput: {data:?}");
            }
            other_encoders(&borrowed, &sources, engine, &encoded, &mut knobs);
            assert!(decrypt_in_place(&mut encoded).unwrap().eq(borrowed.iter().copied()));
        }
    }
}

/// `encrypt_seek` from a non-zero position must leave what precedes it and write the same archive. Any table key must
/// give an archive that decrypts back to the entries.
fn other_encoders(borrowed: &[ArchiveEntry], sources: &[Source], engine: Engine, encoded: &[u8], knobs: &mut Knobs) {
    let start = knobs.below(16);
    let mut cursor = Cursor::new(vec![0x55; start]);
    cursor.set_position(start as u64);
    encrypt_seek(sources, engine, &mut cursor).unwrap();
    let written = cursor.into_inner();
    assert!(
        written[..start].iter().all(|&byte| byte == 0x55),
        "{engine}: encrypt_seek wrote before its start"
    );
    assert!(
        written[start..] == *encoded,
        "{engine}: encrypt_seek differs from encrypt_to_vec"
    );

    #[allow(clippy::cast_possible_truncation)]
    let key = knobs.next() as u32;
    let mut storage = vec![MaybeUninit::new(0xAA); encoded.len() + knobs.below(4)];
    let archive = encrypt_with_key(borrowed, engine, &mut storage, key).unwrap();
    assert_eq!(archive.len(), encoded.len(), "{engine}: key {key:#x} changed the size");
    assert!(
        decrypt_in_place(archive).unwrap().eq(borrowed.iter().copied()),
        "{engine}: key {key:#x} does not round-trip"
    );
}

/// The bytes a visitor reads from each payload: all of them, or a prefix that leaves the rest for the decoder to skip.
fn read_some<R: rpgmad_lib::io::Read + ?Sized>(
    knobs: &mut Knobs,
    found: &mut Entries,
    path: &[u8],
    size: u32,
    payload: &mut Payload<'_, R>,
) -> std::io::Result<()> {
    let size = size as usize;
    let want = if knobs.one_in(2) { size } else { knobs.below(size + 1) };
    let mut bytes = Vec::new();
    payload.take(want as u64).read_to_end(&mut bytes)?;
    found.push((path.to_vec(), bytes));
    Ok(())
}

/// Checks `result` and the entries the visitor saw against `expected`. The visitor may have read only a prefix of each
/// payload. With a workspace smaller than `expected` needs, only [`DecodeError::WorkspaceTooSmall`] is right.
fn check_fixed(
    name: &str,
    result: Result<(), DecodeError<std::io::Error>>,
    found: &Entries,
    expected: Option<&Entries>,
    short: bool,
) {
    match (expected, result) {
        (None, result) => assert!(result.is_err(), "{name}: accepted an archive the reference refuses"),
        (Some(_), Err(DecodeError::WorkspaceTooSmall)) if short => {}
        (Some(_), result) if short => panic!("{name}: a short workspace gave {result:?}"),
        (Some(expected), result) => {
            assert!(result.is_ok(), "{name}: refused a valid archive: {result:?}");
            assert_eq!(found.len(), expected.len(), "{name}: entry count");
            for ((path, bytes), (expected_path, data)) in found.iter().zip(expected) {
                assert_eq!(path, expected_path, "{name}: path");
                assert!(data.starts_with(bytes), "{name}: payload prefix differs");
            }
        }
    }
}

/// A capacity for a workspace that needs `need`: exactly that, a little more, or one less when `need` isn't 0.
const fn capacity(knobs: &mut Knobs, need: usize) -> (usize, bool) {
    if need > 0 && knobs.one_in(4) {
        (need - 1, true)
    } else {
        (need + knobs.below(3), false)
    }
}

/// Runs the decoders that take caller-owned workspaces. Their sizes surround what `expected` needs: the forward-only
/// decoder keeps every VX Ace path and record, and otherwise the decoders keep only the longest path.
fn fixed_workspaces(data: &[u8], expected: Option<&Entries>) {
    let mut knobs = Knobs::new(data, 1);
    let vxace = data.get(7) == Some(&3);
    let ((paths, short_paths), (records, short_records), (longest, short_longest)) = match expected {
        Some(entries) => {
            let longest = entries.iter().map(|(path, _)| path.len()).max().unwrap_or(0);
            let (paths, records) = if vxace {
                (entries.iter().map(|(path, _)| path.len()).sum(), entries.len())
            } else {
                (longest, 0)
            };
            (
                capacity(&mut knobs, paths),
                capacity(&mut knobs, records),
                capacity(&mut knobs, longest),
            )
        }
        None => (
            (knobs.below(64), false),
            (knobs.below(8), false),
            (knobs.below(64), false),
        ),
    };

    let mut found = Entries::new();
    let mut input = Trickle {
        inner: data,
        seed: data.len(),
        reads: 0,
    };
    let result = decrypt(
        &mut input,
        &mut vec![0; paths],
        &mut vec![Record::default(); records],
        |path, size, payload| read_some(&mut knobs, &mut found, path, size, payload),
    );
    check_fixed("decrypt", result, &found, expected, short_paths || short_records);

    let mut found = Entries::new();
    let mut input = Trickle {
        inner: Cursor::new(data),
        seed: data.len(),
        reads: 0,
    };
    let result = decrypt_seek(&mut input, &mut vec![0; longest], |path, size, payload| {
        read_some(&mut knobs, &mut found, path, size, payload)
    });
    check_fixed("decrypt_seek", result, &found, expected, short_longest);
}
