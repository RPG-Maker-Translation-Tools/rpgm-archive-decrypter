"""Extract an archive into a new directory, skipping unsafe names and names that are not UTF-8."""

import sys
from pathlib import Path

import rpgmard

if len(sys.argv) != 3:
    sys.exit("Usage: python extract.py Game.rgss3a new-directory")

archive = bytearray(Path(sys.argv[1]).read_bytes())
entries = rpgmard.decrypt_in_place(archive)
# Run from a directory only you can write to. An existing one is refused.
output = Path(sys.argv[2])
output.mkdir()

for entry in entries:
    try:
        # Use "shift_jis" for archives that store Japanese names in Shift JIS.
        name = bytes(entry.path).decode("utf-8")
    except UnicodeDecodeError:
        print("Skipping an entry whose name does not match the encoding", file=sys.stderr)
        continue
    parts = rpgmard.ArchiveEntry(name.encode(), b"").path_components()
    if parts is None:
        print("Skipping an entry with an unsafe name", file=sys.stderr)
        continue
    target = output.joinpath(*(part.decode() for part in parts))
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with target.open("xb") as file:
            file.write(entry.data)
    except FileExistsError:
        print("Skipping", target, "which already exists", file=sys.stderr)
