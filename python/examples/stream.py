"""Write an archive, then read it forward-only and with seeking."""

import sys

import rpgmard


def show(path: bytes, size: int, payload: rpgmard.Payload) -> None:
    print(f"{path.decode()}: {size} bytes, starts with {payload.read(5)!r}")


def skip(path: bytes, size: int, payload: rpgmard.Payload) -> None:
    print(f"{path.decode()}: {size} bytes, skipped")


if len(sys.argv) != 2:
    sys.exit("Usage: python stream.py new.rgss3a")

entries = [
    rpgmard.ArchiveEntry(b"Data\\Actors.rvdata2", b"actors"),
    rpgmard.ArchiveEntry(b"Data\\Items.rvdata2", b"items"),
]
with open(sys.argv[1], "xb") as output:
    rpgmard.encrypt(entries, rpgmard.Engine.Vxace, output)

with open(sys.argv[1], "rb") as archive:
    rpgmard.decrypt(archive, show)
    # A seekable reader needs less workspace and skips payloads without reading them.
    archive.seek(0)
    rpgmard.decrypt(archive, skip, seekable=True)
