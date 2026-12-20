import array
import importlib.metadata
import io
import shutil
import threading
import unittest
import rpgmard as lib


class Bindings(unittest.TestCase):
    def test_distribution(self):
        files = {str(path) for path in importlib.metadata.files("rpgmard")}
        self.assertIn("rpgmard/__init__.pyi", files)
        self.assertIn("rpgmard/py.typed", files)

    def test_roundtrips(self):
        entries = [lib.ArchiveEntry(b"Data/test", b"abc" * 30001), lib.ArchiveEntry(b"\x82\xa0", b"")]
        for engine in lib.Engine:
            output = io.BytesIO()
            lib.encrypt(entries, engine, output)
            expected = lib.encrypt_to_bytes(entries, engine)
            self.assertEqual(output.getvalue(), expected)
            self.assertEqual(len(expected), lib.encrypted_buffer_size(entries, engine))
            self.assertEqual(len(expected), lib.archive_size(engine, [(len(e.path), e.size) for e in entries]))
            for seekable in (False, True):
                for workspace in (None, lib.Workspace(64, 2)):
                    seen, retained = [], []
                    def visit(path, size, payload):
                        retained.append(payload)
                        output = io.BytesIO()
                        shutil.copyfileobj(payload, output, 4096)
                        seen.append((path, output.getvalue()))
                    lib.decrypt(io.BytesIO(expected), visit, seekable=seekable, workspace=workspace)
                    self.assertEqual(seen, [(e.path, e.data) for e in entries])
                    self.assertTrue(retained[0].closed)
                    with self.assertRaises(ValueError):
                        retained[0].read(1)
            buffer = bytearray(expected)
            decoded = lib.decrypt_in_place(buffer)
            self.assertEqual(len(decoded), 2)
            self.assertEqual([(bytes(e.path), bytes(e.data)) for e in decoded], [(e.path, e.data) for e in entries])
    def test_wide_memoryview(self):
        entries = [lib.ArchiveEntry(b"test", memoryview(array.array("I", [1, 2, 3])))]
        for engine in lib.Engine:
            expected = lib.encrypt_to_bytes(entries, engine)
            self.assertEqual(lib.encrypted_buffer_size(entries, engine), len(expected))
            output = io.BytesIO()
            lib.encrypt(entries, engine, output)
            self.assertEqual(output.getvalue(), expected)

    def test_memory_and_empty(self):
        for engine in lib.Engine:
            entries = [lib.ArchiveEntry(b"test", b"payload")]
            archive = lib.encrypt_to_bytes(entries, engine, key=123)
            buffer = bytearray(len(archive) + 8)
            prefix = lib.encrypt_into(entries, engine, buffer, key=123)
            self.assertEqual(prefix, archive)
            with self.assertRaises(BufferError):
                buffer.extend(b"x")
            self.assertEqual(lib.decrypt_in_place(bytearray(archive))[0].data, b"payload")
            self.assertEqual(lib.decrypt_in_place(bytearray(lib.encrypt_to_bytes([], engine))), [])
            with self.assertRaises(lib.EncryptError):
                lib.encrypt_into(entries, engine, bytearray(1))
        self.assertIs(lib.Engine.from_extension("RGSS3A"), lib.Engine.Vxace)
        self.assertIsNone(lib.Engine.from_extension("zip"))
        self.assertEqual(lib.ArchiveEntry(b"Data/test", b"").path_components(), [b"Data", b"test"])
        self.assertIsNone(lib.ArchiveEntry(b"../test", b"").path_components())

    def test_partial_and_failures(self):
        archive = lib.encrypt_to_bytes([lib.ArchiveEntry(b"a", b"abcd"), lib.ArchiveEntry(b"b", b"efgh")], lib.Engine.Vxace)
        seen = []
        lib.decrypt(io.BytesIO(archive), lambda path, size, payload: seen.append(payload.read(1)))
        self.assertEqual(seen, [b"a", b"e"])
        seen = []
        lib.decrypt(io.BytesIO(archive), lambda path, size, payload: seen.append(payload.read(None)))
        self.assertEqual(seen, [b"abcd", b"efgh"])
        with self.assertRaises(lib.DecodeError) as error:
            lib.decrypt(io.BytesIO(archive), lambda *args: None, workspace=lib.Workspace(0, 0))
        self.assertEqual(error.exception.kind, "WorkspaceTooSmall")
        with self.assertRaises(lib.DecodeError) as error:
            lib.decrypt(io.BytesIO(b"garbage!"), lambda *args: None)
        self.assertEqual(error.exception.kind, "Archive")
        self.assertIsInstance(error.exception.__cause__, lib.ExtractError)
        original = RuntimeError("original")
        def fail(*args):
            raise original
        with self.assertRaises(RuntimeError) as error:
            lib.decrypt(io.BytesIO(archive), fail)
        self.assertIs(error.exception, original)
        class Broken:
            read = fail
        with self.assertRaises(RuntimeError) as error:
            lib.decrypt(Broken(), fail)
        self.assertIs(error.exception, original)

    def test_short_io_and_large_source(self):
        class Reader:
            def __init__(self, size): self.remaining = size
            def read(self, size):
                self.assert_bounded(size)
                count = min(size, self.remaining, 113)
                self.remaining -= count
                return b"z" * count
            def assert_bounded(self, size):
                if size < 0 or size > 65536: raise AssertionError(size)
        class Source:
            path = b"large"
            size = 2 * 1024 * 1024
            def __init__(self):
                self.opened = []
            def open(self):
                reader = Reader(self.size)
                reader.closed = False
                reader.close = lambda: setattr(reader, "closed", True)
                self.opened.append(reader)
                return reader
        class Writer(io.BytesIO):
            def write(self, data): return super().write(data[:71])
        source = Source()
        output = Writer()
        lib.encrypt([source], lib.Engine.Older, output)
        self.assertEqual(len(source.opened), 1)
        self.assertTrue(source.opened[0].closed)
        total = 0
        def visit(path, size, payload):
            nonlocal total
            # Large explicit read requests must stay bounded instead of allocating the full declared size.
            first = payload.read(size)
            self.assertLessEqual(len(first), 65536)
            total += len(first)
            chunk = bytearray(8192)
            while count := payload.readinto(chunk): total += count
        lib.decrypt(io.BytesIO(output.getvalue()), visit)
        self.assertEqual(total, Source.size)

    def test_payload_reentrancy_and_threads(self):
        archive = lib.encrypt_to_bytes([lib.ArchiveEntry(b"a", b"abc")], lib.Engine.Older)
        def visit(path, size, payload):
            errors = []
            def other_thread():
                try: payload.read(1)
                except BaseException as error: errors.append(error)
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join()
            self.assertEqual(len(errors), 1)
            self.assertEqual(payload.read(), b"abc")
        lib.decrypt(io.BytesIO(archive), visit)

    def test_invalid_transports_and_source_lengths(self):
        class BadReader:
            def read(self, count): return b"x" * (count + 1)
        with self.assertRaises(ValueError):
            lib.decrypt(BadReader(), lambda *args: None)
        class BadWriter:
            def write(self, data): return len(data) + 1
        entries = [lib.ArchiveEntry(b"a", b"abc")]
        with self.assertRaises(ValueError):
            lib.encrypt(entries, lib.Engine.Older, BadWriter())
        class Source:
            path = b"a"
            size = 2
            def open(self): return io.BytesIO(b"abc")
        with self.assertRaises(lib.EncodeError):
            lib.encrypt([Source()], lib.Engine.Vxace, io.BytesIO())
        archive = lib.encrypt_to_bytes(entries, lib.Engine.Older)
        class Interrupted(io.BytesIO):
            def __init__(self, data):
                super().__init__(data)
                self.interrupt = True
            def read(self, count):
                if self.interrupt:
                    self.interrupt = False
                    raise InterruptedError()
                return super().read(min(count, 3))
        saved = []
        def visit(path, size, payload):
            saved.append(payload._native)
            self.assertEqual(payload.read(), b"abc")
        lib.decrypt(Interrupted(archive), visit)
        with self.assertRaises(ValueError): saved[0].read(1)

    def test_reentrant_read(self):
        entries = [lib.ArchiveEntry(b"a", b"x" * 20000)]
        archive = lib.encrypt_to_bytes(entries, lib.Engine.Older)
        class Reader(io.BytesIO):
            payload = None
            def read(self, count):
                if self.payload is not None:
                    self.payload.read(1)
                return super().read(count)
        reader = Reader(archive)
        def visit(path, size, payload):
            reader.payload = payload
            payload.read()
        with self.assertRaises(ValueError):
            lib.decrypt(reader, visit)


if __name__ == "__main__":
    unittest.main()
