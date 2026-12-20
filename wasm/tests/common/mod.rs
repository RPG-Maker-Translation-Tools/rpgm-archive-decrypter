use js_sys::Uint8Array;
use rpgmard_wasm::{ArchiveEntry, Engine, decrypt_archive, encrypt_archive, engine_from_extension, is_safe_entry_path};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

fn bytes(array: &Uint8Array) -> Vec<u8> {
    array.to_vec()
}

#[wasm_bindgen_test]
fn round_trip() {
    for engine in [Engine::Older, Engine::Vxace] {
        // "テ" in Shift JIS, which is not UTF-8.
        let entries = vec![
            ArchiveEntry::new(
                Uint8Array::from(&b"Data\\a.rvdata2"[..]),
                Uint8Array::from(&b"hello"[..]),
            ),
            ArchiveEntry::new(Uint8Array::from(&b"\x83e.txt"[..]), Uint8Array::from(&b""[..])),
        ];

        let archive = encrypt_archive(entries, engine).ok().unwrap();
        let decrypted = decrypt_archive(&archive).ok().unwrap();

        assert_eq!(decrypted.len(), 2);
        assert_eq!(bytes(&decrypted[0].path), b"Data\\a.rvdata2");
        assert_eq!(bytes(&decrypted[0].data), b"hello");
        assert_eq!(bytes(&decrypted[1].path), b"\x83e.txt");
        assert_eq!(bytes(&decrypted[1].data), b"");
    }
}

#[wasm_bindgen_test]
fn real_archives_decrypt_to_safe_paths() {
    for archive in [
        include_bytes!("../../../tests/Game.rgss3a").to_vec(),
        include_bytes!("../../../tests/Game.rgss2a").to_vec(),
    ] {
        // The bindings must hand out exactly what the library decrypts. Both decrypt in place, so each gets a copy.
        let mut copy = archive.clone();
        let expected: Vec<_> = rpgmad_lib::decrypt_in_place(&mut copy)
            .unwrap()
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect();

        let entries = decrypt_archive(&Uint8Array::from(archive.as_slice())).ok().unwrap();
        assert!(!entries.is_empty());

        for entry in &entries {
            assert!(is_safe_entry_path(&bytes(&entry.path)));
        }
        let found: Vec<_> = entries
            .iter()
            .map(|entry| (bytes(&entry.path), bytes(&entry.data)))
            .collect();
        assert_eq!(found, expected);
    }
}

#[wasm_bindgen_test]
fn engine_extensions_and_path_safety() {
    assert!(engine_from_extension("RGSS3A") == Some(Engine::Vxace));
    assert!(engine_from_extension("rgssad") == Some(Engine::Older));
    assert!(engine_from_extension("zip").is_none());

    assert!(is_safe_entry_path(b"Data\\Map001.rvdata2"));
    assert!(!is_safe_entry_path(b"..\\escape.png"));
}

#[wasm_bindgen_test]
fn malformed_archives_throw() {
    for archive in [vec![], vec![0; 8], b"RGSSAD\0\x02".to_vec(), b"RGSSAD\0\x03".to_vec()] {
        // The message is the library's own error text for the same bytes.
        let expected = rpgmad_lib::decrypt_in_place(&mut archive.clone())
            .err()
            .unwrap()
            .to_string();

        let error: JsValue = decrypt_archive(&Uint8Array::from(archive.as_slice()))
            .err()
            .unwrap()
            .into();
        let error = error.dyn_into::<js_sys::Error>().unwrap();
        assert_eq!(String::from(error.message()), expected);
    }
}

#[wasm_bindgen_test]
fn synchronous_stream_callbacks() {
    use js_sys::{Array, Function};
    use rpgmard_wasm::{StreamEntry, decrypt_archive_stream, encrypt_archive_stream};

    let make_reader = Function::new_with_args(
        "bytes",
        "let pos = 0; return max => { const chunk = bytes.subarray(pos, pos + Math.min(3, max)); pos += chunk.length; \
         return chunk; }",
    );
    let reader = |bytes: &Uint8Array| {
        make_reader
            .call1(&JsValue::UNDEFINED, bytes)
            .unwrap()
            .unchecked_into::<Function>()
    };
    let make_writer = Function::new_with_args(
        "out",
        "return bytes => { const n = Math.min(2, bytes.length); out.push(...bytes.subarray(0, n)); return n; }",
    );
    let writer = |out: &Array| {
        make_writer
            .call1(&JsValue::UNDEFINED, out)
            .unwrap()
            .unchecked_into::<Function>()
    };
    for engine in [Engine::Older, Engine::Vxace] {
        let plain = Uint8Array::from(&b"plaintext"[..]);
        let name = Uint8Array::from(&b"p"[..]);
        let entry = || StreamEntry::new(&name, 9.0, reader(&plain)).unwrap();
        let encoded = Array::new();
        encrypt_archive_stream(vec![entry(), entry()], engine, &writer(&encoded)).unwrap();
        let archive = Uint8Array::new(&encoded);
        let decoded = Array::new();
        let visit: Function = Function::new_with_args(
            "write",
            "let i = 0; return (path, size) => { if (path[0] !== 112 || size !== 9) throw Error('metadata'); return \
             i++ === 0 ? null : write; }",
        )
        .call1(&JsValue::UNDEFINED, &writer(&decoded))
        .unwrap()
        .unchecked_into();
        decrypt_archive_stream(&reader(&archive), &visit).unwrap();
        assert_eq!(Uint8Array::new(&decoded).to_vec(), plain.to_vec());

        let throwing = Function::new_no_args("throw 42");
        assert_eq!(
            encrypt_archive_stream(vec![entry()], engine, &throwing)
                .unwrap_err()
                .as_f64(),
            Some(42.0)
        );
        let throwing_visit = Function::new_no_args("return () => { throw 42; }");
        assert_eq!(
            decrypt_archive_stream(&reader(&archive), &throwing_visit)
                .unwrap_err()
                .as_f64(),
            Some(42.0)
        );
        assert!(encrypt_archive_stream(vec![entry()], engine, &Function::new_no_args("return 0")).is_err());
        assert!(
            decrypt_archive_stream(
                &Function::new_with_args("max", "return new Uint8Array(max + 1)"),
                &visit
            )
            .is_err()
        );
    }
}

#[wasm_bindgen_test]
fn synchronous_seek_callbacks() {
    use js_sys::{Array, Function};
    use rpgmard_wasm::decrypt_archive_seek;

    let make_seekable = Function::new_with_args(
        "bytes",
        "let pos = 0; return [max => { const chunk = bytes.subarray(pos, pos + Math.min(3, max)); pos += \
         chunk.length; return chunk; }, (offset, whence) => { pos = offset + [0, pos, bytes.length][whence]; return \
         pos; }];",
    );
    let make_writer = Function::new_with_args(
        "out",
        "return bytes => { const n = Math.min(2, bytes.length); out.push(...bytes.subarray(0, n)); return n; }",
    );
    let make_visit = |out: &Array| {
        let writer = make_writer
            .call1(&JsValue::UNDEFINED, out)
            .unwrap()
            .unchecked_into::<Function>();
        Function::new_with_args(
            "write",
            "let i = 0; return (path, size) => { if (path[0] !== 112 || size !== 9) throw Error('metadata'); return \
             i++ === 0 ? null : write; }",
        )
        .call1(&JsValue::UNDEFINED, &writer)
        .unwrap()
        .unchecked_into::<Function>()
    };
    let plain = Uint8Array::from(&b"plaintext"[..]);
    let name = Uint8Array::from(&b"p"[..]);
    for engine in [Engine::Older, Engine::Vxace] {
        let entries = vec![
            ArchiveEntry::new(name.clone(), plain.clone()),
            ArchiveEntry::new(name.clone(), plain.clone()),
        ];
        let archive = encrypt_archive(entries, engine).ok().unwrap();
        let pair: Array = make_seekable
            .call1(&JsValue::UNDEFINED, &archive)
            .unwrap()
            .unchecked_into();
        let read: Function = pair.get(0).unchecked_into();
        let seek: Function = pair.get(1).unchecked_into();
        let decoded = Array::new();
        decrypt_archive_seek(&read, &seek, &make_visit(&decoded)).unwrap();
        assert_eq!(Uint8Array::new(&decoded).to_vec(), plain.to_vec());

        if engine == Engine::Vxace {
            let pair: Array = make_seekable
                .call1(&JsValue::UNDEFINED, &archive)
                .unwrap()
                .unchecked_into();
            let read: Function = pair.get(0).unchecked_into();
            let throwing = Function::new_no_args("throw 42");
            assert_eq!(
                decrypt_archive_seek(&read, &throwing, &make_visit(&Array::new()))
                    .unwrap_err()
                    .as_f64(),
                Some(42.0)
            );
            let pair: Array = make_seekable
                .call1(&JsValue::UNDEFINED, &archive)
                .unwrap()
                .unchecked_into();
            let read: Function = pair.get(0).unchecked_into();
            assert!(
                decrypt_archive_seek(&read, &Function::new_no_args("return -1"), &make_visit(&Array::new())).is_err()
            );
        }
    }
}
