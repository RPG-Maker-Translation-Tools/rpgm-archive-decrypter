"""
rgssad — Decoder, encoder, streaming reader, and path validator for RPG Maker
encrypted archives (.rgssad, .rgss2a, .rgss3a).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import io
import os
from pathlib import Path
import struct
from typing import BinaryIO, Iterable, Iterator, Sequence

__all__ = [
    "MAGIC",
    "DEFAULT_XP_KEY",
    "MAX_ENTRIES",
    "DEFAULT_CHUNK_SIZE",
    "Engine",
    "RgssadError",
    "TruncatedError",
    "InvalidHeaderError",
    "InvalidEngineError",
    "CorruptError",
    "TooManyEntriesError",
    "ArchiveTooLargeError",
    "InvalidPathError",
    "ArchiveEntry",
    "Archive",
    "EntryStream",
    "ArchiveReader",
    "step",
    "step_n",
    "table_key",
    "xor_content",
    "engine_from_extension",
    "validate_path",
    "loads",
    "dumps",
    "load",
    "dump",
    "extract_all",
]

MAGIC = b"RGSSAD\x00"
DEFAULT_XP_KEY = 0xDEADCAFE
MAX_ENTRIES = 1 << 20  # 1,048,576
DEFAULT_CHUNK_SIZE = 8192

_U32_MASK = 0xFFFFFFFF
_U32_STRUCT = struct.Struct("<I")
_VXA_REC_STRUCT = struct.Struct("<IIII")

_FORBIDDEN_CHARS = frozenset('<>:"|?*')
_WINDOWS_RESERVED_DEVICES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
    }
)


class Engine(IntEnum):
    """RGSS archive engine version byte."""

    XP_VX = 1
    VX_ACE = 3


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class RgssadError(Exception):
    """Base exception for all RGSSAD archive errors."""


class TruncatedError(RgssadError):
    """Raised when an archive field or payload extends past EOF."""

    def __init__(self, offset: int, message: str | None = None) -> None:
        self.offset = offset
        super().__init__(message or f"Archive truncated at offset {offset}")


class InvalidHeaderError(RgssadError):
    """Raised when the 7-byte magic header does not match 'RGSSAD\\0'."""

    def __init__(self, message: str = "Invalid RGSSAD magic header") -> None:
        super().__init__(message)


class InvalidEngineError(RgssadError):
    """Raised when the engine byte is neither 1 (XP/VX) nor 3 (VX Ace)."""

    def __init__(self, engine: int, message: str | None = None) -> None:
        self.engine = engine
        super().__init__(message or f"Invalid engine byte: {engine:#04x}")


class CorruptError(RgssadError):
    """Raised when VX Ace content offsets violate table/ordering invariants."""

    def __init__(self, offset: int, message: str | None = None) -> None:
        self.offset = offset
        super().__init__(message or f"Corrupt archive structure at offset {offset}")


class TooManyEntriesError(RgssadError):
    """Raised when an archive exceeds MAX_ENTRIES (2^20)."""

    def __init__(self, message: str = f"Archive exceeds {MAX_ENTRIES} entries") -> None:
        super().__init__(message)


class ArchiveTooLargeError(RgssadError, ValueError):
    """Raised when an encoded field or total archive size exceeds u32 (2^32 - 1)."""


class InvalidPathError(RgssadError, ValueError):
    """Raised when an entry path fails security/component validation."""


# ---------------------------------------------------------------------------
# Cipher primitives & affine math
# ---------------------------------------------------------------------------


def step(key: int) -> int:
    """Advance the LCG key by one step: (7 * k + 3) mod 2^32."""
    return (7 * key + 3) & _U32_MASK


def _compose_affine(a1: int, b1: int, a2: int, b2: int) -> tuple[int, int]:
    """Compose x -> (a1*x + b1) followed by y -> (a2*y + b2) mod 2^32."""
    return ((a2 * a1) & _U32_MASK, (a2 * b1 + b2) & _U32_MASK)


def _step_affine(n: int) -> tuple[int, int]:
    """Return (a, b) such that step^n(k) = (a * k + b) mod 2^32 in O(log n)."""
    if n < 0:
        raise ValueError("Step count n must be non-negative")
    res_a, res_b = 1, 0
    cur_a, cur_b = 7, 3
    while n:
        if n & 1:
            res_a, res_b = _compose_affine(res_a, res_b, cur_a, cur_b)
        cur_a, cur_b = _compose_affine(cur_a, cur_b, cur_a, cur_b)
        n >>= 1
    return res_a, res_b


def step_n(key: int, n: int) -> int:
    """Compute step^n(key) mod 2^32 in O(log n) time."""
    a, b = _step_affine(n)
    return (a * key + b) & _U32_MASK


def table_key(seed: int) -> int:
    """Derive the VX Ace constant table key K = (9 * seed + 3) mod 2^32."""
    return (9 * seed + 3) & _U32_MASK


# Precomputed 8-step affine jump (a8, b8) for 8-word unrolled XOR blocks
_STEP8_A, _STEP8_B = _step_affine(8)
_BLOCK32_STRUCT = struct.Struct("<8I")


def xor_content(k0: int, data: bytes | bytearray | memoryview) -> bytes:
    """
    Encrypt or decrypt an entry's payload starting from key k0.

    Word j (4 bytes) is XORed with LE(step^j(k0)). Trailing 1..3 bytes are
    XORed with the low bytes of the next key.
    """
    mv = memoryview(data)
    total = len(mv)
    if total == 0:
        return b""

    out = bytearray(total)
    out_mv = memoryview(out)
    k = k0 & _U32_MASK
    pos = 0

    # Process 32-byte (8-word) blocks using 8 independent LCG lanes
    block_end = total - (total % 32)
    if block_end > 0:
        k0_l = k
        k1_l = (7 * k0_l + 3) & _U32_MASK
        k2_l = (7 * k1_l + 3) & _U32_MASK
        k3_l = (7 * k2_l + 3) & _U32_MASK
        k4_l = (7 * k3_l + 3) & _U32_MASK
        k5_l = (7 * k4_l + 3) & _U32_MASK
        k6_l = (7 * k5_l + 3) & _U32_MASK
        k7_l = (7 * k6_l + 3) & _U32_MASK
        a8, b8 = _STEP8_A, _STEP8_B
        pack_into = _BLOCK32_STRUCT.pack_into
        unpack_from = _BLOCK32_STRUCT.unpack_from

        while pos < block_end:
            w0, w1, w2, w3, w4, w5, w6, w7 = unpack_from(mv, pos)
            pack_into(
                out_mv,
                pos,
                w0 ^ k0_l,
                w1 ^ k1_l,
                w2 ^ k2_l,
                w3 ^ k3_l,
                w4 ^ k4_l,
                w5 ^ k5_l,
                w6 ^ k6_l,
                w7 ^ k7_l,
            )
            k0_l = (a8 * k0_l + b8) & _U32_MASK
            k1_l = (a8 * k1_l + b8) & _U32_MASK
            k2_l = (a8 * k2_l + b8) & _U32_MASK
            k3_l = (a8 * k3_l + b8) & _U32_MASK
            k4_l = (a8 * k4_l + b8) & _U32_MASK
            k5_l = (a8 * k5_l + b8) & _U32_MASK
            k6_l = (a8 * k6_l + b8) & _U32_MASK
            k7_l = (a8 * k7_l + b8) & _U32_MASK
            pos += 32

        k = k0_l

    # Remaining whole 4-byte words
    word_end = total - (total % 4)
    unpack_u32 = _U32_STRUCT.unpack_from
    pack_u32 = _U32_STRUCT.pack_into
    while pos < word_end:
        (w,) = unpack_u32(mv, pos)
        pack_u32(out_mv, pos, w ^ k)
        k = (7 * k + 3) & _U32_MASK
        pos += 4

    # Trailing 1..3 bytes
    rem = total - pos
    if rem:
        kb = _U32_STRUCT.pack(k)
        for i in range(rem):
            out[pos + i] = mv[pos + i] ^ kb[i]

    return bytes(out)


def _xor_xp_path(cipher_path: bytes | bytearray | memoryview, key: int) -> tuple[bytes, int]:
    """Decrypt/encrypt an XP/VX path byte-by-byte, returning (result, next_key)."""
    n = len(cipher_path)
    out = bytearray(n)
    k = key & _U32_MASK
    for i, b in enumerate(cipher_path):
        out[i] = b ^ (k & 0xFF)
        k = (7 * k + 3) & _U32_MASK
    return bytes(out), k


def _xor_vxa_path(cipher_path: bytes | bytearray | memoryview, key: int) -> bytes:
    """Decrypt/encrypt a VX Ace path with the repeating 4-byte mask LE(K)."""
    n = len(cipher_path)
    if n == 0:
        return b""
    kb = _U32_STRUCT.pack(key & _U32_MASK)
    out = bytearray(n)
    for i, b in enumerate(cipher_path):
        out[i] = b ^ kb[i & 3]
    return bytes(out)


# ---------------------------------------------------------------------------
# Helpers & Path Validation
# ---------------------------------------------------------------------------


def engine_from_extension(path: str | os.PathLike[str]) -> Engine:
    """
    Determine the archive engine from a filename extension (ASCII case-insensitive).

    Matches .rgssad and .rgss2a to Engine.XP_VX (1), and .rgss3a to Engine.VX_ACE (3).
    """
    ext = os.fspath(path)
    if isinstance(ext, bytes):
        ext_str = ext.decode("ascii", errors="ignore")
    else:
        ext_str = ext
    suffix = Path(ext_str).suffix.lower()
    if suffix in (".rgssad", ".rgss2a"):
        return Engine.XP_VX
    if suffix == ".rgss3a":
        return Engine.VX_ACE
    raise ValueError(f"Unsupported RGSS archive extension: {suffix!r}")


def validate_path(path: str) -> list[str]:
    """
    Validate a decoded Unicode archive path and split it into safe relative components.

    Rejects empty components, '.' or '..', Windows forbidden characters,
    control characters U+0000..U+001F, components ending in '.' or ' ',
    and Windows reserved device names (including superscript variants).
    """
    normalized = path.replace("\\", "/")
    parts = normalized.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            raise InvalidPathError(f"Unsafe or empty path component in {path!r}")
        if part[-1] in (".", " "):
            raise InvalidPathError(f"Path component ends with dot or space: {part!r}")
        for ch in part:
            if ord(ch) <= 0x1F or ch in _FORBIDDEN_CHARS:
                raise InvalidPathError(f"Forbidden character {ch!r} in path {path!r}")
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in _WINDOWS_RESERVED_DEVICES:
            raise InvalidPathError(f"Reserved Windows device name in path: {part!r}")
    return parts


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ArchiveEntry:
    """A single archive entry consisting of raw path bytes and payload bytes."""

    path: bytes
    data: bytes

    def path_components(self, encoding: str = "utf-8", errors: str = "strict") -> list[str]:
        """
        Decode the raw path bytes using `encoding` and validate path safety.

        Always decodes to Unicode before splitting on '\\' or '/' so multi-byte
        encodings like Shift JIS (cp932) do not split on trailing 0x5C bytes.
        """
        decoded = self.path.decode(encoding, errors=errors)
        return validate_path(decoded)


@dataclass(slots=True)
class Archive:
    """In-memory representation of an RGSSAD/RGSS2A/RGSS3A archive."""

    engine: Engine
    entries: list[ArchiveEntry]
    seed: int = 0

    def to_bytes(self) -> bytes:
        """Serialize the archive to bytes."""
        return dumps(self.entries, engine=self.engine, seed=self.seed)

    def save(
        self,
        target: str | os.PathLike[str] | BinaryIO,
        *,
        engine: Engine | int | None = None,
        seed: int | None = None,
    ) -> None:
        """Write the archive to a file path or binary stream."""
        resolved_engine = Engine(engine) if engine is not None else self.engine
        resolved_seed = self.seed if seed is None else seed
        dump(self.entries, target, engine=resolved_engine, seed=resolved_seed)

    def extract_all(
        self,
        dest_dir: str | os.PathLike[str],
        *,
        encoding: str = "utf-8",
        errors: str = "strict",
        overwrite: bool = False,
    ) -> list[Path]:
        """Safely extract all entries into `dest_dir` after validating paths."""
        return extract_all(
            self.entries,
            dest_dir,
            encoding=encoding,
            errors=errors,
            overwrite=overwrite,
        )


# ---------------------------------------------------------------------------
# In-memory decode & encode
# ---------------------------------------------------------------------------


def _validate_header(header: bytes | bytearray | memoryview) -> Engine:
    if len(header) < 8:
        raise TruncatedError(0)
    if bytes(header[:7]) != MAGIC:
        raise InvalidHeaderError()
    eng = header[7]
    if eng == Engine.XP_VX:
        return Engine.XP_VX
    if eng == Engine.VX_ACE:
        return Engine.VX_ACE
    raise InvalidEngineError(eng)


def _decode_xp_vx_bytes(mv: memoryview) -> list[ArchiveEntry]:
    total_len = len(mv)
    pos = 8
    key = DEFAULT_XP_KEY
    entries: list[ArchiveEntry] = []

    while pos < total_len:
        if len(entries) >= MAX_ENTRIES:
            raise TooManyEntriesError()

        if pos + 4 > total_len:
            raise TruncatedError(pos)
        (raw_path_size,) = _U32_STRUCT.unpack_from(mv, pos)
        path_size = raw_path_size ^ key
        key = (7 * key + 3) & _U32_MASK
        pos += 4

        if pos + path_size > total_len:
            raise TruncatedError(pos)
        path, key = _xor_xp_path(mv[pos : pos + path_size], key)
        pos += path_size

        if pos + 4 > total_len:
            raise TruncatedError(pos)
        (raw_data_size,) = _U32_STRUCT.unpack_from(mv, pos)
        data_size = raw_data_size ^ key
        key = (7 * key + 3) & _U32_MASK
        pos += 4

        if pos + data_size > total_len:
            raise TruncatedError(pos)
        data = xor_content(key, mv[pos : pos + data_size])
        pos += data_size

        entries.append(ArchiveEntry(path=path, data=data))

    return entries


def _decode_vx_ace_bytes(mv: memoryview) -> tuple[list[ArchiveEntry], int]:
    total_len = len(mv)
    if total_len < 12:
        raise TruncatedError(8)

    (seed,) = _U32_STRUCT.unpack_from(mv, 8)
    k = table_key(seed)
    pos = 12
    records: list[tuple[int, int, int, int, bytes]] = []

    while True:
        if pos + 4 > total_len:
            raise TruncatedError(pos)
        (raw_offset,) = _U32_STRUCT.unpack_from(mv, pos)
        offset = raw_offset ^ k
        if offset == 0:
            table_end = pos
            break

        if len(records) >= MAX_ENTRIES:
            raise TooManyEntriesError()

        if pos + 16 > total_len:
            raise TruncatedError(pos + 12)
        _, raw_data_size, raw_entry_key, raw_path_size = _VXA_REC_STRUCT.unpack_from(mv, pos)
        data_size = raw_data_size ^ k
        entry_key = raw_entry_key ^ k
        path_size = raw_path_size ^ k

        path_start = pos + 16
        path_end = path_start + path_size
        if path_end > total_len:
            raise TruncatedError(path_start)

        path = _xor_vxa_path(mv[path_start:path_end], k)
        records.append((pos, offset, data_size, entry_key, path))
        pos = path_end

    # Validate content ranges in table order before decrypting
    min_offset = table_end + 4
    entries: list[ArchiveEntry] = []
    for record_pos, offset, data_size, entry_key, path in records:
        if offset < min_offset:
            raise CorruptError(record_pos)
        if offset + data_size > total_len:
            raise TruncatedError(offset)
        min_offset = offset + data_size

    for _, offset, data_size, entry_key, path in records:
        data = xor_content(entry_key, mv[offset : offset + data_size])
        entries.append(ArchiveEntry(path=path, data=data))

    return entries, seed


def loads(data: bytes | bytearray | memoryview) -> Archive:
    """Decode an RGSSAD/RGSS2A/RGSS3A archive from an in-memory buffer."""
    mv = memoryview(data)
    engine = _validate_header(mv)
    if engine is Engine.XP_VX:
        return Archive(engine=Engine.XP_VX, entries=_decode_xp_vx_bytes(mv))
    entries, seed = _decode_vx_ace_bytes(mv)
    return Archive(engine=Engine.VX_ACE, entries=entries, seed=seed)


def _check_encode_limits(entries: Sequence[ArchiveEntry], engine: Engine, seed: int) -> int:
    if not (0 <= seed <= _U32_MASK):
        raise ValueError(f"Seed must be a u32 (0..2^32-1), got {seed}")
    if len(entries) > MAX_ENTRIES:
        raise TooManyEntriesError()

    total = 8 if engine is Engine.XP_VX else 28
    per_entry_overhead = 8 if engine is Engine.XP_VX else 16

    for entry in entries:
        plen = len(entry.path)
        dlen = len(entry.data)
        if plen > _U32_MASK or dlen > _U32_MASK:
            raise ArchiveTooLargeError("Entry path or data exceeds u32 maximum size")
        total += per_entry_overhead + plen + dlen

    if total > _U32_MASK:
        raise ArchiveTooLargeError(f"Encoded archive size ({total} bytes) exceeds u32 limit")
    return total


def dumps(
    entries: Iterable[ArchiveEntry],
    *,
    engine: Engine | int = Engine.VX_ACE,
    seed: int = 0,
) -> bytes:
    """Encode entries into an RGSSAD/RGSS2A/RGSS3A byte string."""
    eng = Engine(engine)
    entry_list = list(entries)
    total_size = _check_encode_limits(entry_list, eng, seed)

    out = bytearray(total_size)
    out[0:7] = MAGIC
    out[7] = int(eng)

    if eng is Engine.XP_VX:
        pos = 8
        key = DEFAULT_XP_KEY
        for entry in entry_list:
            plen = len(entry.path)
            _U32_STRUCT.pack_into(out, pos, plen ^ key)
            key = (7 * key + 3) & _U32_MASK
            pos += 4

            enc_path, key = _xor_xp_path(entry.path, key)
            out[pos : pos + plen] = enc_path
            pos += plen

            dlen = len(entry.data)
            _U32_STRUCT.pack_into(out, pos, dlen ^ key)
            key = (7 * key + 3) & _U32_MASK
            pos += 4

            out[pos : pos + dlen] = xor_content(key, entry.data)
            pos += dlen
        return bytes(out)

    # VX Ace
    _U32_STRUCT.pack_into(out, 8, seed)
    k = table_key(seed)
    pos = 12
    data_offset = 28 + sum(16 + len(e.path) for e in entry_list)

    for entry in entry_list:
        plen = len(entry.path)
        dlen = len(entry.data)
        # Canonical encoder uses entry_key = K, stored as K ^ K = 0
        _VXA_REC_STRUCT.pack_into(
            out,
            pos,
            data_offset ^ k,
            dlen ^ k,
            0,  # k ^ k
            plen ^ k,
        )
        pos += 16
        out[pos : pos + plen] = _xor_vxa_path(entry.path, k)
        pos += plen
        data_offset += dlen

    # 16-byte terminator: LE(K) followed by 12 zero bytes
    _U32_STRUCT.pack_into(out, pos, k)
    pos += 16

    for entry in entry_list:
        dlen = len(entry.data)
        out[pos : pos + dlen] = xor_content(k, entry.data)
        pos += dlen

    return bytes(out)


# ---------------------------------------------------------------------------
# Streaming I/O
# ---------------------------------------------------------------------------


def _read_exact_bounded(
    stream: BinaryIO,
    count: int,
    start_offset: int,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> bytes:
    """
    Read exactly `count` bytes using bounded chunks so huge declared sizes
    never cause unbounded upfront allocation on truncated streams.
    """
    if count == 0:
        return b""
    buf = bytearray()
    remaining = count
    offset = start_offset
    while remaining > 0:
        to_read = min(remaining, chunk_size)
        chunk = stream.read(to_read)
        if not chunk:
            raise TruncatedError(start_offset)
        buf.extend(chunk)
        n = len(chunk)
        remaining -= n
        offset += n
    return bytes(buf)


def _skip_bounded(
    stream: BinaryIO,
    count: int,
    start_offset: int,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> None:
    """Advance `stream` by `count` bytes via bounded reads, raising TruncatedError on early EOF."""
    remaining = count
    while remaining > 0:
        to_read = min(remaining, chunk_size)
        chunk = stream.read(to_read)
        if not chunk:
            raise TruncatedError(start_offset)
        remaining -= len(chunk)


def _write_all(stream: BinaryIO, data: bytes | bytearray | memoryview) -> None:
    """Write all bytes to a blocking stream, handling short writes."""
    mv = memoryview(data)
    total = len(mv)
    sent = 0
    while sent < total:
        written = stream.write(mv[sent:])
        if written is None:
            # Some Python file-like wrappers return None when writing everything
            return
        if written <= 0:
            raise OSError("Short write returned 0 bytes on non-empty buffer")
        sent += written


class EntryStream(io.RawIOBase):
    """
    Streaming reader for a single entry's decrypted content.

    Maintains the current 4-byte word key and intra-word phase (0..3) so callers
    can read arbitrary chunk sizes without loading the full payload into memory.
    """

    def __init__(
        self,
        stream: BinaryIO,
        data_offset: int,
        data_size: int,
        k0: int,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        self._stream = stream
        self._data_offset = data_offset
        self._size = data_size
        self._k0 = k0 & _U32_MASK
        self._key = self._k0
        self._phase = 0
        self._pos = 0
        self._chunk_size = chunk_size

    @property
    def size(self) -> int:
        return self._size

    @property
    def remaining(self) -> int:
        return self._size - self._pos

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        try:
            return bool(self._stream.seekable())
        except Exception:
            return False

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if not self.seekable():
            raise io.UnsupportedOperation("Underlying stream is not seekable")
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._size + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        if target < 0:
            raise ValueError("Negative seek position")
        if target > self._size:
            target = self._size

        self._stream.seek(self._data_offset + target, io.SEEK_SET)
        self._pos = target
        self._key = step_n(self._k0, target // 4)
        self._phase = target % 4
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if self._pos >= self._size or size == 0:
            return b""
        to_read = self.remaining if size < 0 else min(size, self.remaining)
        raw = _read_exact_bounded(
            self._stream,
            to_read,
            self._data_offset + self._pos,
            chunk_size=self._chunk_size,
        )
        out = bytearray(len(raw))
        idx = 0
        n = len(raw)

        # Finish partial 4-byte word if phase != 0
        if self._phase != 0:
            kb = _U32_STRUCT.pack(self._key)
            take = min(4 - self._phase, n)
            for i in range(take):
                out[idx + i] = raw[idx + i] ^ kb[self._phase + i]
            idx += take
            self._phase += take
            if self._phase == 4:
                self._phase = 0
                self._key = (7 * self._key + 3) & _U32_MASK

        # Whole 4-byte words
        rem = n - idx
        whole_bytes = rem - (rem % 4)
        if whole_bytes > 0:
            out[idx : idx + whole_bytes] = xor_content(self._key, raw[idx : idx + whole_bytes])
            self._key = step_n(self._key, whole_bytes // 4)
            idx += whole_bytes

        # Trailing partial word
        tail = n - idx
        if tail > 0:
            kb = _U32_STRUCT.pack(self._key)
            for i in range(tail):
                out[idx + i] = raw[idx + i] ^ kb[i]
            self._phase = tail

        self._pos += n
        return bytes(out)

    def readinto(self, b: bytearray | memoryview) -> int:  # type: ignore[override]
        mv = memoryview(b).cast("B")
        data = self.read(len(mv))
        n = len(data)
        mv[:n] = data
        return n

    def discard_remaining(self) -> None:
        """Consume or seek past any unread bytes of this entry."""
        rem = self.remaining
        if rem <= 0:
            return
        err_offset = self._data_offset + self._pos
        if self.seekable():
            cur = self._stream.tell()
            end_pos = self._stream.seek(0, io.SEEK_END)
            target = cur + rem
            if target > end_pos:
                self._stream.seek(end_pos, io.SEEK_SET)
                raise TruncatedError(err_offset)
            self._stream.seek(target, io.SEEK_SET)
        else:
            _skip_bounded(self._stream, rem, err_offset, chunk_size=self._chunk_size)
        self._pos = self._size
        self._key = step_n(self._k0, self._size // 4)
        self._phase = self._size % 4


class ArchiveReader:
    """
    Streaming decoder for RGSSAD/RGSS2A/RGSS3A archives.

    Works on both forward-only and seekable binary streams using bounded reads.
    Iterating yields `(path_bytes, EntryStream)` pairs; any unread payload bytes
    are automatically skipped when advancing to the next entry.
    """

    def __init__(
        self,
        stream: BinaryIO,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self._stream = stream
        self._chunk_size = chunk_size
        self._started = False
        self._finished = False
        self._engine: Engine | None = None
        self._seed: int = 0
        self._active_entry: EntryStream | None = None

    @property
    def engine(self) -> Engine:
        self._ensure_header()
        assert self._engine is not None
        return self._engine

    @property
    def seed(self) -> int:
        self._ensure_header()
        return self._seed

    def _ensure_header(self) -> None:
        if self._started:
            return
        self._started = True
        header = _read_exact_bounded(self._stream, 8, 0, chunk_size=self._chunk_size)
        self._engine = _validate_header(header)

    def __iter__(self) -> Iterator[tuple[bytes, EntryStream]]:
        if self._finished:
            return
        self._ensure_header()
        if self._engine is Engine.XP_VX:
            yield from self._iter_xp_vx()
        else:
            yield from self._iter_vx_ace()
        self._finished = True

    def _iter_xp_vx(self) -> Iterator[tuple[bytes, EntryStream]]:
        stream = self._stream
        pos = 8
        key = DEFAULT_XP_KEY
        count = 0

        while True:
            if self._active_entry is not None:
                self._active_entry.discard_remaining()
                self._active_entry = None

            first = stream.read(1)
            if not first:
                # Clean EOF on an entry boundary
                break

            if count >= MAX_ENTRIES:
                raise TooManyEntriesError()

            rest_psize = _read_exact_bounded(stream, 3, pos, chunk_size=self._chunk_size)
            (raw_path_size,) = _U32_STRUCT.unpack(first + rest_psize)
            path_size = raw_path_size ^ key
            key = (7 * key + 3) & _U32_MASK
            pos += 4

            enc_path = _read_exact_bounded(stream, path_size, pos, chunk_size=self._chunk_size)
            path, key = _xor_xp_path(enc_path, key)
            pos += path_size

            raw_dsize_bytes = _read_exact_bounded(stream, 4, pos, chunk_size=self._chunk_size)
            (raw_data_size,) = _U32_STRUCT.unpack(raw_dsize_bytes)
            data_size = raw_data_size ^ key
            key = (7 * key + 3) & _U32_MASK
            pos += 4

            entry_stream = EntryStream(
                stream,
                data_offset=pos,
                data_size=data_size,
                k0=key,
                chunk_size=self._chunk_size,
            )
            self._active_entry = entry_stream
            count += 1
            yield path, entry_stream
            pos += data_size

        if self._active_entry is not None:
            self._active_entry.discard_remaining()
            self._active_entry = None

    def _iter_vx_ace(self) -> Iterator[tuple[bytes, EntryStream]]:
        stream = self._stream
        seed_bytes = _read_exact_bounded(stream, 4, 8, chunk_size=self._chunk_size)
        (self._seed,) = _U32_STRUCT.unpack(seed_bytes)
        k = table_key(self._seed)
        pos = 12
        records: list[tuple[int, int, int, int, bytes]] = []

        while True:
            raw_off_bytes = _read_exact_bounded(stream, 4, pos, chunk_size=self._chunk_size)
            (raw_offset,) = _U32_STRUCT.unpack(raw_off_bytes)
            offset = raw_offset ^ k
            if offset == 0:
                table_end = pos
                stream_pos = pos + 4
                break

            if len(records) >= MAX_ENTRIES:
                raise TooManyEntriesError()

            rec_tail = _read_exact_bounded(stream, 12, pos + 12, chunk_size=self._chunk_size)
            raw_data_size, raw_entry_key, raw_path_size = struct.unpack("<III", rec_tail)
            data_size = raw_data_size ^ k
            entry_key = raw_entry_key ^ k
            path_size = raw_path_size ^ k

            enc_path = _read_exact_bounded(
                stream, path_size, pos + 16, chunk_size=self._chunk_size
            )
            path = _xor_vxa_path(enc_path, k)
            records.append((pos, offset, data_size, entry_key, path))
            pos += 16 + path_size

        # Validate ordering & table bounds
        min_offset = table_end + 4
        for record_pos, offset, data_size, _, _ in records:
            if offset < min_offset:
                raise CorruptError(record_pos)
            min_offset = offset + data_size

        is_seekable = False
        try:
            is_seekable = bool(stream.seekable())
        except Exception:
            is_seekable = False

        eof_pos: int | None = None
        if is_seekable:
            cur = stream.tell()
            eof_pos = stream.seek(0, io.SEEK_END)
            stream.seek(cur, io.SEEK_SET)

        for _, offset, data_size, entry_key, path in records:
            if self._active_entry is not None:
                self._active_entry.discard_remaining()
                self._active_entry = None

            gap = offset - stream_pos
            if gap > 0:
                if is_seekable:
                    assert eof_pos is not None
                    if offset > eof_pos:
                        raise TruncatedError(offset)
                    stream.seek(offset, io.SEEK_SET)
                else:
                    _skip_bounded(stream, gap, stream_pos, chunk_size=self._chunk_size)
                stream_pos = offset
            elif is_seekable and eof_pos is not None and offset > eof_pos:
                raise TruncatedError(offset)

            if is_seekable and eof_pos is not None and offset + data_size > eof_pos:
                raise TruncatedError(offset)

            entry_stream = EntryStream(
                stream,
                data_offset=offset,
                data_size=data_size,
                k0=entry_key,
                chunk_size=self._chunk_size,
            )
            self._active_entry = entry_stream
            yield path, entry_stream
            stream_pos = offset + data_size

        if self._active_entry is not None:
            self._active_entry.discard_remaining()
            self._active_entry = None


def load(
    source: str | os.PathLike[str] | BinaryIO,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Archive:
    """Load an entire RGSSAD/RGSS2A/RGSS3A archive from a file path or binary stream."""
    if isinstance(source, (str, os.PathLike)):
        with open(source, "rb") as f:
            return loads(f.read())

    reader = ArchiveReader(source, chunk_size=chunk_size)
    entries = [ArchiveEntry(path=p, data=s.read()) for p, s in reader]
    return Archive(engine=reader.engine, entries=entries, seed=reader.seed)


def dump(
    entries: Iterable[ArchiveEntry],
    target: str | os.PathLike[str] | BinaryIO,
    *,
    engine: Engine | int | None = None,
    seed: int = 0,
) -> None:
    """
    Write entries to a file path or binary stream.

    If `engine` is omitted and `target` is a path, the engine is inferred from
    the filename extension (.rgssad/.rgss2a -> XP_VX, .rgss3a -> VX_ACE).
    """
    if isinstance(target, (str, os.PathLike)):
        resolved_engine = Engine(engine) if engine is not None else engine_from_extension(target)
        payload = dumps(entries, engine=resolved_engine, seed=seed)
        with open(target, "wb") as f:
            _write_all(f, payload)
        return

    resolved_engine = Engine(engine) if engine is not None else Engine.VX_ACE
    payload = dumps(entries, engine=resolved_engine, seed=seed)
    _write_all(target, payload)


def extract_all(
    entries: Iterable[ArchiveEntry],
    dest_dir: str | os.PathLike[str],
    *,
    encoding: str = "utf-8",
    errors: str = "strict",
    overwrite: bool = False,
) -> list[Path]:
    """
    Safely extract archive entries to `dest_dir`.

    Validates all decoded path components against traversal, forbidden characters,
    and Windows device names before creating directories or writing files.
    """
    base = Path(dest_dir).resolve()
    written_paths: list[Path] = []

    for entry in entries:
        parts = entry.path_components(encoding=encoding, errors=errors)
        target = base.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        mode = "wb" if overwrite else "xb"
        with open(target, mode) as f:
            _write_all(f, entry.data)
        written_paths.append(target)

    return written_paths