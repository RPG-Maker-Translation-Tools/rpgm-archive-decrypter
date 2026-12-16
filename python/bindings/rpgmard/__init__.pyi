"""Binary, synchronous RPG Maker archive operations. Paths are raw bytes."""

from enum import IntEnum
from typing import BinaryIO, Callable, Iterable, Iterator, Protocol

XP_RGSSAD_EXT: str
VX_RGSS2A_EXT: str
VXACE_RGSS3A_EXT: str

class Engine(IntEnum):
    """Archive format: `Older` for XP and VX, `Vxace` for VX Ace."""

    Older = 1
    Vxace = 3
    def is_older(self) -> bool:
        """Whether this is the XP/VX format."""
    def is_vx_ace(self) -> bool:
        """Whether this is the VX Ace format."""
    @classmethod
    def from_extension(cls, extension: str) -> Engine | None:
        """Engine for `rgssad`, `rgss2a` or `rgss3a`, else `None`."""

class EntrySource(Protocol):
    """An entry to pack from storage. `open` must yield exactly `size` bytes."""

    @property
    def path(self) -> bytes | memoryview:
        """Raw path inside the archive."""
    @property
    def size(self) -> int:
        """Payload length in bytes."""
    def open(self) -> BinaryIO:
        """A new binary stream over the payload."""

class ArchiveEntry:
    """A raw path and its plaintext. Entries from `decrypt_in_place` borrow the buffer."""

    path: bytes | memoryview
    data: bytes | memoryview
    def __init__(self, path: bytes | memoryview, data: bytes | memoryview) -> None: ...
    @property
    def size(self) -> int:
        """Payload length in bytes."""
    def open(self) -> BinaryIO:
        """A binary stream over a copy of the data."""
    def path_components(self) -> list[bytes] | None:
        """Path split into components, or `None` if it is unsafe to create on disk."""

class Entries(Iterator[ArchiveEntry]):
    """Decrypted entries in archive order. `len()` gives how many remain."""

    def __iter__(self) -> Entries: ...
    def __next__(self) -> ArchiveEntry: ...
    def __len__(self) -> int: ...

class Payload:
    """Read-only stream of one entry. Valid only inside the visitor, on its thread; closed when it returns."""

    @property
    def closed(self) -> bool:
        """Whether the payload can no longer be read."""
    def close(self) -> None:
        """Stop reading; the rest of the entry is skipped."""
    def readable(self) -> bool:
        """Always `True`."""
    def read(self, size: int | None = -1) -> bytes:
        """Read up to `size` bytes, or the rest when negative. Empty at the end."""
    def readinto(self, buffer: bytearray | memoryview) -> int:
        """Fill writable storage and return the byte count."""

class Workspace:
    """Reusable scratch space for `decrypt`: path bytes and VX Ace entry records."""

    def __init__(self, path_capacity: int, record_capacity: int) -> None:
        """Seeking needs the longest path. Forward-only VX Ace needs all paths and one record per entry."""

class ExtractError(Exception):
    """The archive is invalid. `kind` names the failure."""

    kind: str
    header: bytes
    engine: int
    offset: int
class EncryptError(Exception):
    """The entries cannot form an archive. `kind` names the failure."""

    kind: str
class DecodeError(Exception):
    """Stream decryption failed. `kind` names the failure."""

    kind: str
class EncodeError(Exception):
    """Stream encryption failed."""

def decrypt(reader: BinaryIO, visitor: Callable[[bytes, int, Payload], object], *, seekable: bool = False, workspace: Workspace | None = None) -> None:
    """Call `visitor(path, size, payload)` for each entry of a binary stream. `seekable=True` needs less workspace. Earlier visits stand if a later entry fails."""
def encrypt(entries: Iterable[EntrySource], engine: Engine, writer: BinaryIO) -> None:
    """Write an archive of `EntrySource` objects to a binary stream. A failure can leave partial output."""
def decrypt_in_place(buffer: bytearray) -> Entries:
    """Decrypt `buffer` itself and return entries borrowing from it."""
def encrypt_into(entries: Iterable[ArchiveEntry], engine: Engine, buffer: bytearray, *, key: int = 0) -> memoryview:
    """Encrypt into caller storage and return a view of the archive. `key` seeds the VX Ace table."""
def encrypt_to_bytes(entries: Iterable[ArchiveEntry], engine: Engine, *, key: int = 0) -> bytes:
    """Return a new archive. `key` seeds the VX Ace table."""
def archive_size(engine: Engine, lengths: Iterable[tuple[int, int]]) -> int:
    """Archive size for (path length, payload length) pairs."""
def encrypted_buffer_size(entries: Iterable[ArchiveEntry], engine: Engine) -> int:
    """Buffer size `encrypt_into` needs for these entries, or `usize::MAX` if they exceed format or target buffer limits."""
