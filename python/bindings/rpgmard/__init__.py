"""Binary, synchronous RPG Maker archive operations. Paths are raw bytes."""
from dataclasses import dataclass
from enum import IntEnum
from io import BytesIO, RawIOBase
import operator
import threading
from typing import Protocol, BinaryIO
from . import _native
from ._native import Workspace, ExtractError, EncryptError, DecodeError, EncodeError

XP_RGSSAD_EXT = "rgssad"
VX_RGSS2A_EXT = "rgss2a"
VXACE_RGSS3A_EXT = "rgss3a"


class Engine(IntEnum):
    Older = 1
    Vxace = 3

    def is_older(self):
        return self is Engine.Older

    def is_vx_ace(self):
        return self is Engine.Vxace

    @classmethod
    def from_extension(cls, extension):
        value = _native.engine_from_extension(extension)
        return None if value is None else cls(value)

    def __str__(self):
        return "XP/VX" if self.is_older() else "VXAce"


class EntrySource(Protocol):
    path: bytes
    size: int

    def open(self) -> BinaryIO: ...


@dataclass(frozen=True)
class ArchiveEntry:
    path: bytes | memoryview
    data: bytes | memoryview

    @property
    def size(self):
        return len(self.data)

    def open(self):
        return BytesIO(self.data)

    def path_components(self):
        return _native.path_components(bytes(self.path))


class Entries:
    def __init__(self, entries):
        self._entries = iter(entries)
        self._remaining = len(entries)

    def __iter__(self):
        return self

    def __len__(self):
        return self._remaining

    def __next__(self):
        entry = next(self._entries)
        self._remaining -= 1
        return entry


class Payload(RawIOBase):
    """Read-only entry stream, valid only inside the visitor callback."""
    def __init__(self, native, size):
        super().__init__()
        self._native = native
        self._remaining = size
        self._thread = threading.get_ident()

    def readable(self):
        return True

    def read(self, size=-1):
        if threading.get_ident() != self._thread:
            raise ValueError("payload belongs to another thread")
        if self.closed:
            raise ValueError("payload is closed")
        size = operator.index(size)
        if size < 0:
            chunks = []
            while self._remaining:
                chunks.append(self.read(min(self._remaining, 65536)))
                if not chunks[-1]:
                    break
            return b"".join(chunks)
        result = self._native.read(min(size, self._remaining))
        self._remaining -= len(result)
        return result

    def readinto(self, buffer):
        view = memoryview(buffer).cast("B")
        if view.readonly:
            raise TypeError("readinto requires writable storage")
        data = self.read(len(view))
        view[:len(data)] = data
        return len(data)


def decrypt(reader, visitor, *, seekable=False, workspace=None):
    def visit(path, size, native):
        payload = Payload(native, size)
        try:
            visitor(path, size, payload)
        finally:
            payload.close()
    _native.decrypt(reader, visit, seekable, workspace)


def encrypt(entries, engine, writer, *, seekable=False):
    sources = []
    for entry in entries:
        if isinstance(entry, ArchiveEntry):
            entry = ArchiveEntry(bytes(entry.path), bytes(entry.data))
        sources.append((bytes(entry.path), entry.size, entry.open))
    _native.encrypt(sources, engine, writer, seekable)


def _memory_entries(entries):
    return [(bytes(entry.path), bytes(entry.data)) for entry in entries]


def decrypt_in_place(buffer):
    offsets = _native.decrypt_in_place(buffer)
    view = memoryview(buffer)
    return Entries([ArchiveEntry(view[path:path + path_len], view[data:data + data_len])
                    for path, path_len, data, data_len in offsets])


def encrypt_into(entries, engine, buffer, *, key=0):
    count = _native.encrypt_into(_memory_entries(entries), engine, buffer, key)
    return memoryview(buffer)[:count]


def encrypt_to_bytes(entries, engine, *, key=0):
    entries = _memory_entries(entries)
    size = _native.archive_size(engine, [(len(path), len(data)) for path, data in entries])
    buffer = bytearray(size)
    _native.encrypt_into(entries, engine, buffer, key)
    return bytes(buffer)


def archive_size(engine, lengths):
    return _native.archive_size(engine, list(lengths))


def encrypted_buffer_size(entries, engine):
    return _native.encrypted_buffer_size(_memory_entries(entries), engine)


def read_exact(reader, buffer):
    view = memoryview(buffer).cast("B")
    if view.readonly:
        raise TypeError("read_exact requires writable storage")
    position = 0
    while position < len(view):
        try:
            data = reader.read(len(view) - position)
        except InterruptedError:
            continue
        if not isinstance(data, bytes) or len(data) > len(view) - position:
            raise ValueError("invalid read result")
        if not data:
            raise EOFError("unexpected end of stream")
        view[position:position + len(data)] = data
        position += len(data)


def write_all(writer, buffer):
    view = memoryview(buffer).cast("B")
    while view:
        try:
            count = operator.index(writer.write(view.tobytes()))
        except InterruptedError:
            continue
        if count <= 0 or count > len(view):
            raise ValueError("invalid write count")
        view = view[count:]


__all__ = ["Engine", "ArchiveEntry", "Entries", "EntrySource", "Payload", "Workspace",
           "ExtractError", "EncryptError", "DecodeError", "EncodeError", "decrypt",
           "encrypt", "decrypt_in_place", "encrypt_into", "encrypt_to_bytes",
           "archive_size", "encrypted_buffer_size", "read_exact", "write_all",
           "XP_RGSSAD_EXT", "VX_RGSS2A_EXT", "VXACE_RGSS3A_EXT"]
