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
        return memoryview(self.data).nbytes

    def open(self):
        return BytesIO(self.data)

    def path_components(self):
        return _native.path_components(bytes(self.path))


class Payload(RawIOBase):
    """Read-only entry stream, valid only inside the visitor callback."""
    def __init__(self, native):
        super().__init__()
        self._native = native
        self._thread = threading.get_ident()

    def readable(self):
        return True

    def read(self, size=-1):
        if threading.get_ident() != self._thread:
            raise ValueError("payload belongs to another thread")
        if self.closed:
            raise ValueError("payload is closed")
        size = -1 if size is None else operator.index(size)
        if size < 0:
            return b"".join(iter(lambda: self.read(65536), b""))
        return self._native.read(min(size, 65536))

    def readinto(self, buffer):
        view = memoryview(buffer).cast("B")
        if view.readonly:
            raise TypeError("readinto requires writable storage")
        data = self.read(len(view))
        view[:len(data)] = data
        return len(data)


def decrypt(reader, visitor, *, seekable=False, workspace=None):
    def visit(path, size, native):
        payload = Payload(native)
        try:
            visitor(path, size, payload)
        finally:
            payload.close()
    _native.decrypt(reader, visit, seekable, workspace)


def encrypt(entries, engine, writer):
    sources = []
    for entry in entries:
        sources.append((bytes(entry.path), entry.size, entry.open))
    _native.encrypt(sources, engine, writer)


def _as_bytes(value):
    # `bytes` is immutable, so the native side borrows it. Anything else, a view into a buffer the output may
    # overwrite included, is copied.
    return value if type(value) is bytes else bytes(value)


def _memory_entries(entries):
    return [(_as_bytes(entry.path), _as_bytes(entry.data)) for entry in entries]


def decrypt_in_place(buffer):
    offsets = _native.decrypt_in_place(buffer)
    view = memoryview(buffer)
    return [ArchiveEntry(view[path:path + path_len], view[data:data + data_len])
            for path, path_len, data, data_len in offsets]


def encrypt_into(entries, engine, buffer, *, key=0):
    count = _native.encrypt_into(_memory_entries(entries), engine, buffer, key)
    return memoryview(buffer)[:count]


def encrypt_to_bytes(entries, engine, *, key=0):
    return _native.encrypt_to_bytes(_memory_entries(entries), engine, key)


def archive_size(engine, lengths):
    return _native.archive_size(engine, list(lengths))


def encrypted_buffer_size(entries, engine):
    return _native.encrypted_buffer_size([(memoryview(entry.path).nbytes, memoryview(entry.data).nbytes) for entry in entries], engine)


__all__ = ["Engine", "ArchiveEntry", "EntrySource", "Payload", "Workspace",
           "ExtractError", "EncryptError", "DecodeError", "EncodeError", "decrypt",
           "encrypt", "decrypt_in_place", "encrypt_into", "encrypt_to_bytes",
           "archive_size", "encrypted_buffer_size",
           "XP_RGSSAD_EXT", "VX_RGSS2A_EXT", "VXACE_RGSS3A_EXT"]
